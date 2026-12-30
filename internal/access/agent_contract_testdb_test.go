package access

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// One device's life against the real handlers and the migrated schema, with
// the messages the agent's own tests produce (api/agent-v1/): it enrols, reads
// its configuration, reports in the current and in the older shape, shows in
// the fleet list as it reported itself, and is refused everywhere once it is
// revoked.
func TestAgentContractLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	contract := loadAgentContract(t)

	var orgID string
	if err := db.Pool.QueryRow(ctx,
		`INSERT INTO organizations (name, slug) VALUES ('contract-org', 'contract-org') RETURNING id::text`).Scan(&orgID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	octx := orgctx.With(ctx, orgctx.Org{ID: orgID})
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO agent_enrollment_tokens (token_hash, description, expires_at, reusable, revoked, org_id)
		  VALUES ($1, 'test', NOW() + interval '1 hour', true, false, $2)`, []any{sha256Hex("enrolment-token"), orgID}},
		{`INSERT INTO posture_checks (name, check_type, platforms, parameters, severity, enabled, org_id)
		  VALUES ('OS version', 'os_version', '["windows"]', '{"min_version":"10.0"}', 'high', true, $1)`, []any{orgID}},
	} {
		if _, err := db.Pool.Exec(octx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	support := NewRemoteSupportHandler(zap.NewNop(), db, h)
	router := gin.New()
	public := router.Group("/api/v1/access")
	h.RegisterAgentPublicRoutes(public)
	support.RegisterRemoteSupportPublicRoutes(public)
	h.RegisterAgentAdminRoutes(router.Group("/api/v1/access", func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: orgID}))
		c.Set("user_id", "00000000-0000-0000-0000-0000000000aa")
		c.Next()
	}), nil, nil, nil)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var agentID, credential string
	call := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		path = "/api/v1/access" + path
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if credential == "" {
			req.Header.Set("Authorization", "Bearer enrolment-token")
		} else {
			req.Header.Set("Authorization", "Bearer "+credential)
			req.Header.Set("X-Agent-ID", agentID)
			req.Header.Set("X-Auth-Token", credential)
		}
		ts, sig := signAgentRequest(t, key, method, path, agentID, time.Now(), body)
		req.Header.Set(headerAgentKeyTimestamp, ts)
		req.Header.Set(headerAgentKeySignature, sig)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	decode := func(raw []byte, into any) {
		t.Helper()
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatalf("%v in %s", err, raw)
		}
	}

	// Enrol. The key in the message is replaced by one this test can sign with.
	var enrol map[string]any
	decode(readContractMessage(t, "enroll-request"), &enrol)
	enrol["device_key"].(map[string]any)["public_key"] = base64.StdEncoding.EncodeToString(der)
	body, _ := json.Marshal(enrol)
	w := call(http.MethodPost, "/agent/enroll", body)
	if w.Code != http.StatusOK {
		t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	contract.checkMessage(t, "EnrollResponse", w.Body.Bytes())
	var enrolled struct {
		AgentID   string `json:"agent_id"`
		AuthToken string `json:"auth_token"`
		Status    string `json:"status"`
		KeyBound  bool   `json:"device_key_bound"`
	}
	decode(w.Body.Bytes(), &enrolled)
	if enrolled.AgentID == "" || enrolled.AuthToken == "" || enrolled.Status != "active" || !enrolled.KeyBound {
		t.Fatalf("enrolled as %+v", enrolled)
	}
	agentID, credential = enrolled.AgentID, enrolled.AuthToken

	// Register a key, as a device that enrolled without one does: once, then
	// the same one again.
	if _, err := db.Pool.Exec(octx, `UPDATE enrolled_agents SET device_public_key = NULL
		WHERE agent_id = $1 AND org_id = $2`, agentID, orgID); err != nil {
		t.Fatal(err)
	}
	deviceKey, _ := json.Marshal(enrol["device_key"])
	contract.checkMessage(t, "DeviceKey", deviceKey)
	for _, want := range []int{http.StatusCreated, http.StatusOK} {
		w = call(http.MethodPost, "/agent/device-key", deviceKey)
		if w.Code != want {
			t.Fatalf("device key: %d %s, want %d", w.Code, w.Body, want)
		}
		contract.checkMessage(t, "DeviceKeyResponse", w.Body.Bytes())
		if want == http.StatusCreated {
			checkEveryProperty(t, contract, "DeviceKeyResponse", w.Body.Bytes())
		}
	}

	// Configure.
	w = call(http.MethodGet, "/agent/config", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("config: %d %s", w.Code, w.Body)
	}
	contract.checkMessage(t, "ConfigResponse", w.Body.Bytes())
	var cfg struct {
		Checks []struct {
			CheckType string         `json:"check_type"`
			Severity  string         `json:"severity"`
			Params    map[string]any `json:"params"`
		} `json:"checks"`
		OrgNetworkPolicy struct {
			Version string `json:"version"`
		} `json:"org_network_policy"`
	}
	decode(w.Body.Bytes(), &cfg)
	if len(cfg.Checks) != 1 || cfg.Checks[0].CheckType != "os_version" || cfg.Checks[0].Severity != "high" ||
		cfg.Checks[0].Params["min_version"] != "10.0" || cfg.OrgNetworkPolicy.Version == "" {
		t.Errorf("config = %s", w.Body)
	}

	// Report, in the current shape and in the older one: the same outcome.
	for _, name := range []string{"report-request", "report-request-flat"} {
		if _, err := db.Pool.Exec(octx, `UPDATE enrolled_agents SET compliance_score = NULL, tunnel_status = NULL,
			agent_version = NULL WHERE agent_id = $1 AND org_id = $2`, agentID, orgID); err != nil {
			t.Fatal(err)
		}
		msg := strings.NewReplacer("0123456789abcdef", cfg.OrgNetworkPolicy.Version, `"agent-1"`, `"`+agentID+`"`).
			Replace(string(readContractMessage(t, name)))
		w = call(http.MethodPost, "/agent/report", []byte(msg))
		if w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		contract.checkMessage(t, "ReportResponse", w.Body.Bytes())
		checkEveryProperty(t, contract, "ReportResponse", w.Body.Bytes())

		w = call(http.MethodGet, "/agents", nil)
		var fleet []agentRecord
		decode(w.Body.Bytes(), &fleet)
		if len(fleet) != 1 {
			t.Fatalf("%s: fleet = %s", name, w.Body)
		}
		got := fleet[0]
		// high passed (3), medium failed (2).
		if got.AgentID != agentID || got.Hostname != "PC-1" || got.Platform != "windows" ||
			got.AgentVersion != "0.6.0" || math.Abs(got.ComplianceScore-0.6) > 0.001 || got.LastReportAt == nil {
			t.Errorf("%s: fleet row = %+v", name, got)
		}
		if got.TunnelStatus == nil || got.TunnelStatus.State != "up" || got.TunnelStatus.Version != "1.18.7" ||
			got.TunnelStatus.Mode != "split" || got.TunnelStatus.LastError != "nft: not installed" ||
			len(got.TunnelStatus.Services) != 2 || got.TunnelStatus.Services[0].Name != "files" ||
			!reflect.DeepEqual(got.TunnelStatus.PolicyGaps, []string{"block_direct", "name_resolution"}) ||
			got.TunnelPolicyState != "applied_with_gaps" {
			t.Errorf("%s: tunnel = %+v, policy %q", name, got.TunnelStatus, got.TunnelPolicyState)
		}
		var update agentUpdateResult
		decode(got.UpdateState, &update)
		if update.State != "failed" || update.Version != "0.7.0" || update.Error != "signature" {
			t.Errorf("%s: update = %+v", name, update)
		}
		for check, want := range map[string]string{"os_version": "pass", "disk_encryption": "fail"} {
			var status string
			if err := db.Pool.QueryRow(octx, `SELECT status FROM agent_posture_results
				WHERE agent_id = $1 AND org_id = $2 AND check_type = $3 ORDER BY reported_at DESC LIMIT 1`,
				agentID, orgID, check).Scan(&status); err != nil || status != want {
				t.Errorf("%s: %s stored as %q (%v), want %q", name, check, status, err, want)
			}
		}
	}

	// Remote support. The device names no organization, and its session is found
	// in the one it is enrolled in; another device's session is not its to answer.
	var adminID, sessionID, otherSession string
	if err := db.Pool.QueryRow(octx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, 'contract-admin', 'contract-admin@example.test', true) RETURNING id::text`, orgID).Scan(&adminID); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}
	for id, device := range map[*string]string{&sessionID: agentID, &otherSession: "another-device"} {
		if err := db.Pool.QueryRow(octx, `INSERT INTO remote_support_sessions (agent_id, admin_user_id, mode, status, consent_status, org_id)
			VALUES ($1, $3, 'view', 'pending', 'pending', $2) RETURNING id::text`, device, orgID, adminID).Scan(id); err != nil {
			t.Fatalf("seed session: %v", err)
		}
	}
	consent := func(session string) int {
		return call(http.MethodPost, "/agent/remote-support/sessions/"+session+"/consent", []byte(`{"decision":"grant"}`)).Code
	}
	if code := consent(sessionID); code != http.StatusOK {
		t.Errorf("the device's consent answered %d", code)
	}
	if code := consent(otherSession); code != http.StatusUnauthorized {
		t.Errorf("consent to another device's session answered %d", code)
	}

	// Claim. The fleet token left the device without an owner; the person the
	// admin routes are signed in as takes it.
	if _, err := db.Pool.Exec(octx, `INSERT INTO users (id, org_id, username, email, enabled)
		VALUES ('00000000-0000-0000-0000-0000000000aa', $1, 'contract-owner', 'contract-owner@example.test', true)`, orgID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	w = call(http.MethodPost, "/agent/claim", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("claim: %d %s", w.Code, w.Body)
	}
	contract.checkMessage(t, "ClaimResponse", w.Body.Bytes())
	checkEveryProperty(t, contract, "ClaimResponse", w.Body.Bytes())

	// Revoke. Every route a device calls with its credential answers the same.
	if w = call(http.MethodDelete, "/agents/"+agentID, nil); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	covered := 0
	for _, r := range router.Routes() {
		path := strings.TrimPrefix(r.Path, "/api/v1/access")
		var body string
		switch path {
		case "/agent/config", "/agent/remote-support/sessions/:id/ws":
		case "/agent/report":
			body = strings.ReplaceAll(string(readContractMessage(t, "report-request")), `"agent-1"`, `"`+agentID+`"`)
		case "/agent/enroll":
			// The person's token is good and the device is not: it stays revoked.
			enrolBody, _ := json.Marshal(enrol)
			body = string(enrolBody)
		case "/agent/device-key":
			raw, _ := json.Marshal(enrol["device_key"])
			body = string(raw)
		case "/agent/commands/:command_id/result":
			body = `{"status":"done"}`
		case "/agent/diagnostics", "/agent/tpm/challenge", "/agent/tpm/proof":
			body = `{}`
		case "/agent/remote-support/sessions/:id/consent":
			body = `{"decision":"grant"}`
		case "/agent/claim":
		default:
			continue
		}
		covered++
		path = strings.NewReplacer(":id", sessionID, ":command_id", sessionID).Replace(path)
		keep := credential
		if path == "/agent/enroll" {
			credential = ""
		}
		w := call(r.Method, path, []byte(body))
		credential = keep
		var refusal struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &refusal)
		if w.Code != http.StatusForbidden || refusal.Code != "agent_revoked" {
			t.Errorf("%s %s for a revoked device: %d %s", r.Method, path, w.Code, w.Body)
		}
		contract.checkMessage(t, "Error", w.Body.Bytes())
	}
	if covered != 11 {
		t.Errorf("checked %d device routes, want 11", covered)
	}
}

// POST /api/v1/access/enroll, the real handler: an enrolment token in the body
// or a session with the agent.enroll scope gets a ticket; a token nobody
// issued and a session without the scope get the contract's refusal.
func TestAgentContractOverlayTicket(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Skip("no test database")
	}
	t.Cleanup(cleanup)
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	contract := loadAgentContract(t)

	var orgID string
	userID := bearerSubject // the user of the session tokens below
	if err := db.Pool.QueryRow(ctx,
		`INSERT INTO organizations (name, slug) VALUES ('ticket-org', 'ticket-org') RETURNING id::text`).Scan(&orgID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	octx := orgctx.With(ctx, orgctx.Org{ID: orgID})
	if _, err := db.Pool.Exec(octx, `INSERT INTO users (id, org_id, username, email, enabled)
		VALUES ($1, $2, 'ticket-user', 'ticket-user@example.test', true)`, userID, orgID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	// A pending ticket already on file, so no controller is asked for one.
	ticket, err := jwt.NewWithClaims(jwt.SigningMethodHS256,
		jwt.MapClaims{"exp": time.Now().Add(10 * time.Minute).Unix()}).SignedString([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO agent_enrollment_tokens (token_hash, description, created_by, expires_at, reusable, revoked, org_id)
		  VALUES ($1, 'test', $2, NOW() + interval '1 hour', true, false, $3)`, []any{sha256Hex("ticket-token"), userID, orgID}},
		{`INSERT INTO ziti_identities (ziti_id, name, identity_type, user_id, enrollment_jwt, org_id)
		  VALUES ('zid-ticket', 'ticket-user', 'User', $1, $2, $3)`, []any{userID, ticket, orgID}},
	} {
		if _, err := db.Pool.Exec(octx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{}, oauthJWKSURL: bearerJWKS(t)}
	s.SetZitiManager(&ZitiManager{db: db, logger: zap.NewNop(), cfg: s.config})
	router := gin.New()
	router.POST("/api/v1/access/enroll", func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: orgID}))
		s.handleEnroll(c)
	})
	post := func(token string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"enrollment_token": token})
		contract.checkMessage(t, "OverlayTicketRequest", body)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll", bytes.NewReader(body)))
		return w
	}

	w := post("ticket-token")
	if w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	contract.checkMessage(t, "OverlayTicket", w.Body.Bytes())
	checkEveryProperty(t, contract, "OverlayTicket", w.Body.Bytes())
	if !strings.Contains(w.Body.String(), ticket) {
		t.Errorf("enroll answered %s, want the ticket on file", w.Body)
	}

	w = post("never-issued")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d %s, want 401", w.Code, w.Body)
	}
	contract.checkMessage(t, "Error", w.Body.Bytes())

	// A session sends no body.
	session := func(scope string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll", nil)
		req.Header.Set("Authorization", "Bearer "+scopedBearer(t, orgID, scope))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	w = session("openid " + enrollScope)
	if w.Code != http.StatusOK {
		t.Fatalf("enroll with a session: %d %s", w.Code, w.Body)
	}
	contract.checkMessage(t, "OverlayTicket", w.Body.Bytes())

	w = session("openid")
	if w.Code != http.StatusForbidden {
		t.Errorf("a session without the scope: %d %s, want 403", w.Code, w.Body)
	}
	contract.checkMessage(t, "Error", w.Body.Bytes())
}
