package access

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// otherHalf is the second signature anyone can make from a valid one: (R, -S).
func otherHalf(t *testing.T, sigB64 string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	sig.S.Sub(elliptic.P256().Params().N, sig.S)
	if der, err = asn1.Marshal(sig); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// Every route that takes a device's credential takes it alone from an older
// agent, and only with the device's own, unused signature once the device has
// shown that it signs. Two replicas share what was used, and the token by
// itself cannot take the requirement back.
func TestADeviceThatSignsItsRequestsIsHeldToIt(t *testing.T) {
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
	var orgID, userID, sessionID string
	if err := db.Pool.QueryRow(ctx,
		`INSERT INTO organizations (name, slug) VALUES ('signed-org', 'signed-org') RETURNING id::text`).Scan(&orgID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	octx := orgctx.With(ctx, orgctx.Org{ID: orgID})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(octx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if err := db.Pool.QueryRow(octx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, 'signed-user', 'signed-user@example.test', true) RETURNING id::text`, orgID).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	exec(`INSERT INTO agent_enrollment_tokens (token_hash, description, expires_at, reusable, revoked, org_id)
		VALUES ($1, 'test', NOW() + interval '1 hour', true, false, $2)`, sha256Hex("enrol"), orgID)

	replica := func() *gin.Engine {
		h := NewAgentAPIHandler(zap.NewNop(), db, nil, nil)
		// The remote-support handler is built without the agent handler, which
		// is optional; the check is not.
		support := NewRemoteSupportHandler(zap.NewNop(), db, nil)
		svc := &Service{db: db, logger: zap.NewNop(), agentHandler: h}
		r := gin.New()
		public := r.Group("/api/v1/access")
		h.RegisterAgentPublicRoutes(public)
		support.RegisterRemoteSupportPublicRoutes(public)
		public.POST("/agent/windows-apps/report", svc.handleAgentWindowsAppReport)
		signedIn := r.Group("/api/v1/access", func(c *gin.Context) {
			c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: orgID}))
			c.Set("user_id", userID)
		})
		signedIn.POST("/agent/claim", h.HandleClaimAgent)
		return r
	}
	one, two := replica(), replica()

	priv, pub := newTestDeviceKey(t)
	stranger, _ := newTestDeviceKey(t)
	var agentID, credential string
	type signature struct{ ts, sig string }
	send := func(r *gin.Engine, method, path string, body []byte, s signature) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("X-Agent-ID", agentID)
		req.Header.Set("X-Auth-Token", credential)
		req.Header.Set("X-Agent-Accept-Commands", "1")
		if credential == "" {
			req.Header.Set("Authorization", "Bearer enrol")
		}
		if s.sig != "" {
			req.Header.Set(headerAgentKeyTimestamp, s.ts)
			req.Header.Set(headerAgentKeySignature, s.sig)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	signed := func(key *ecdsa.PrivateKey, method, path string, body []byte) signature {
		ts, sig := signAgentRequest(t, key, method, path, agentID, time.Now(), body)
		return signature{ts, sig}
	}
	shown := func() bool {
		t.Helper()
		var yes bool
		if err := db.Pool.QueryRow(octx, `SELECT device_signs_requests_at IS NOT NULL FROM enrolled_agents
			WHERE agent_id = $1 AND org_id = $2`, agentID, orgID).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}

	const base = "/api/v1/access/agent/"
	enrolment, _ := json.Marshal(map[string]any{
		"hostname": "pc-1", "platform": "windows/amd64", "device_fingerprint": "win:signed",
		"device_key": map[string]string{"public_key": pub, "kind": "tpm"},
	})
	enrol := func() {
		t.Helper()
		agentID, credential = "", ""
		code, body := send(one, http.MethodPost, base+"enroll", enrolment, signature{})
		var got struct {
			AgentID   string `json:"agent_id"`
			AuthToken string `json:"auth_token"`
		}
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil {
			t.Fatalf("enrol: %d %s", code, body)
		}
		agentID, credential = got.AgentID, got.AuthToken
	}
	enrol()
	if err := db.Pool.QueryRow(octx, `INSERT INTO remote_support_sessions (agent_id, admin_user_id, mode, status, consent_status, org_id)
		VALUES ($1, $2, 'view', 'pending', 'pending', $3) RETURNING id::text`, agentID, userID, orgID).Scan(&sessionID); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	// The routes, from the route table: one that is added is checked too.
	type route struct{ method, path string }
	bodies := map[string]string{
		"config": "", "claim": "", "remote-support/sessions/:id/ws": "",
		"report":                              `{"results":[],"signs_requests":true}`,
		"diagnostics":                         `{}`,
		"commands/:command_id/result":         `{"status":"done"}`,
		"remote-support/sessions/:id/consent": `{"decision":"grant"}`,
		"windows-apps/report":                 `{"apps":[]}`,
		"tpm/challenge":                       `{}`,
		"tpm/proof":                           `{}`,
	}
	always := map[string]bool{"report": true, "diagnostics": true, "commands/:command_id/result": true,
		"tpm/challenge": true, "tpm/proof": true}
	routes := map[route]string{}
	for _, r := range one.Routes() {
		name := strings.TrimPrefix(r.Path, base)
		if name == "enroll" || name == "device-key" {
			continue // the first has no device credential yet, the second signs with the key it brings
		}
		if _, ok := bodies[name]; !ok {
			t.Errorf("%s %s takes a device's credential and is not checked here", r.Method, r.Path)
			continue
		}
		path := strings.NewReplacer(":id", sessionID, ":command_id", sessionID).Replace(r.Path)
		routes[route{r.Method, path}] = name
	}
	if len(routes) != len(bodies) {
		t.Fatalf("%d routes, want %d", len(routes), len(bodies))
	}
	refused := func(code int, body, want string) bool {
		return code == http.StatusUnauthorized && strings.Contains(body, `"`+want+`"`)
	}

	// An older agent: its reports are signed, the rest is not and is served.
	const configPath, reportPath = base + "config", base + "report"
	for r, name := range routes {
		code, body := send(one, r.method, r.path, []byte(bodies[name]), signature{})
		if always[name] != refused(code, body, "device_signature_required") {
			t.Errorf("unsigned %s from an older agent: %d %s", name, code, body)
		}
	}
	// A signature that proves nothing changes nothing.
	if code, body := send(one, http.MethodGet, configPath, nil, signed(stranger, http.MethodGet, configPath, nil)); code != http.StatusOK || shown() {
		t.Errorf("config signed by a stranger: %d %s, recorded %v", code, body, shown())
	}

	// The device signs a request it did not have to: it is held to it.
	if code, body := send(one, http.MethodGet, configPath, nil, signed(priv, http.MethodGet, configPath, nil)); code != http.StatusOK || !shown() {
		t.Fatalf("signed config: %d %s, recorded %v", code, body, shown())
	}
	for r, name := range routes {
		payload := []byte(bodies[name])
		if code, body := send(one, r.method, r.path, payload, signature{}); !refused(code, body, "device_signature_required") {
			t.Errorf("%s without a signature: %d %s", name, code, body)
		}
		if code, body := send(one, r.method, r.path, payload, signed(stranger, r.method, r.path, payload)); !refused(code, body, "device_signature_invalid") {
			t.Errorf("%s signed by another key: %d %s", name, code, body)
		}
		if code, body := send(one, r.method, r.path+"?x=1", payload, signed(priv, r.method, r.path, payload)); !refused(code, body, "device_signature_invalid") {
			t.Errorf("%s with a query the signature does not cover: %d %s", name, code, body)
		}
		s := signed(priv, r.method, r.path, payload)
		if code, body := send(one, r.method, r.path, payload, s); code == http.StatusUnauthorized || code >= 500 {
			t.Errorf("%s signed by the device: %d %s", name, code, body)
		}
		if code, body := send(two, r.method, r.path, payload, s); !refused(code, body, "device_signature_replayed") {
			t.Errorf("%s replayed to another replica: %d %s", name, code, body)
		}
		if code, body := send(one, r.method, r.path, payload, signature{s.ts, otherHalf(t, s.sig)}); !refused(code, body, "device_signature_replayed") {
			t.Errorf("%s replayed with the signature rewritten: %d %s", name, code, body)
		}
	}
	if !shown() {
		t.Error("a current agent's report took the record back")
	}

	// Commands go to the request that asked for them under its signature.
	exec(`INSERT INTO agent_commands (org_id, agent_id, kind) VALUES ($1, $2, 'restart')`, orgID, agentID)
	if code, body := send(one, http.MethodGet, configPath, nil, signed(priv, http.MethodGet, configPath, nil)); code != http.StatusOK ||
		strings.Contains(body, `"restart"`) {
		t.Errorf("commands asked for in the unsigned header only: %d %s", code, body)
	}
	const withCommands = configPath + "?commands=1"
	if code, body := send(one, http.MethodGet, withCommands, nil, signed(priv, http.MethodGet, withCommands, nil)); code != http.StatusOK ||
		!strings.Contains(body, `"restart"`) {
		t.Errorf("commands asked for under the signature: %d %s", code, body)
	}

	// Rolled back: the older agent's report is not believed without the key,
	// and with it the device is served as before.
	older := []byte(`{"results":[]}`)
	if code, _ := send(one, http.MethodPost, reportPath, older, signature{}); code != http.StatusUnauthorized || !shown() {
		t.Errorf("the token alone took the record back: %d", code)
	}
	if code, body := send(one, http.MethodPost, reportPath, older, signed(priv, http.MethodPost, reportPath, older)); code != http.StatusAccepted || shown() {
		t.Errorf("an older agent's signed report: %d %s, recorded %v", code, body, shown())
	}
	if code, body := send(one, http.MethodGet, configPath, nil, signature{}); code != http.StatusOK {
		t.Errorf("an older agent's config after a rollback: %d %s", code, body)
	}

	// An enrolment starts over.
	send(one, http.MethodGet, configPath, nil, signed(priv, http.MethodGet, configPath, nil))
	if !shown() {
		t.Fatal("the device signed again and it was not recorded")
	}
	enrol()
	if shown() {
		t.Error("a new enrolment kept the record of the old one")
	}

	// Used signatures go once they have expired, with the device's next request.
	exec(`UPDATE agent_request_signatures SET expires_at = NOW() - interval '1 second' WHERE org_id = $1`, orgID)
	send(one, http.MethodGet, configPath, nil, signed(priv, http.MethodGet, configPath, nil))
	var kept int
	if err := db.Pool.QueryRow(octx, `SELECT COUNT(*) FROM agent_request_signatures WHERE org_id = $1`, orgID).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("%d used signatures kept (%v), want the last one", kept, err)
	}

	// When a signature cannot be recorded, the request is not served.
	exec(`ALTER TABLE agent_request_signatures RENAME TO agent_request_signatures_away`)
	if code, body := send(one, http.MethodGet, configPath, nil, signed(priv, http.MethodGet, configPath, nil)); code != http.StatusServiceUnavailable {
		t.Errorf("a signature that could not be recorded: %d %s", code, body)
	}
}
