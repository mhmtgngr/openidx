package access

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

type supportFixture struct {
	*externalPamFixture
	h   *RemoteSupportHandler
	svc *Service
}

func newSupportFixture(t *testing.T, store recordingStore) *supportFixture {
	t.Helper()
	f := &supportFixture{externalPamFixture: newExternalPamFixture(t)}
	f.h = NewRemoteSupportHandler(zap.NewNop(), f.db, nil)
	if store != nil {
		f.h.SetRecordingStore(store)
	}
	// STEPUP_GATE is off: an unattended session asks for a factor all the same.
	f.svc = &Service{db: f.db, logger: zap.NewNop(), config: &config.Config{StepUpGate: "off", StepUpMaxAge: 15 * time.Minute}}
	f.h.SetUnattendedGate(f.svc.unattendedSupportAllowed)
	return f
}

func (f *supportFixture) device(platform string) string {
	id := "agent-" + platform + "-" + f.suffix + "-" + uuid.NewString()[:8]
	f.exec(`INSERT INTO enrolled_agents (agent_id, device_id, platform, status, auth_token_hash, org_id)
		VALUES ($1, $1, $2, 'active', $3, $4)`, id, platform, sha256Hex("tok"), f.org)
	return id
}

// session signs user in, with a second factor proved ago (never, if negative).
func (f *supportFixture) session(user string, ago time.Duration) string {
	id := f.scalar(`INSERT INTO sessions (id, user_id, org_id, client_id, expires_at)
		VALUES (gen_random_uuid(), $1, $2, 'openidx-console', NOW() + INTERVAL '1 day') RETURNING id::text`, user, f.org)
	if ago >= 0 {
		f.exec(`UPDATE sessions SET mfa_verified_at = $2 WHERE id = $1`, id, time.Now().Add(-ago))
	}
	return id
}

func (f *supportFixture) router(user, role, session string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
		c.Set("user_id", user)
		c.Set("org_id", f.org)
		c.Set("roles", []string{role})
		if session != "" {
			c.Set("session_id", session)
		}
		c.Next()
	})
	f.h.RegisterRemoteSupportAdminRoutes(r.Group(""), f.svc.requireFreshMFA("remote_support.start_session"), f.svc.requireAdminRole(), f.svc.requireOperatorTier())
	f.h.RegisterRemoteSupportPublicRoutes(r.Group(""))
	return r
}

func (f *supportFixture) call(r *gin.Engine, method, path string, body any) (int, map[string]any) {
	f.t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func code(body map[string]any) any {
	if c := body["code"]; c != nil {
		return c
	}
	return body["error"]
}

func TestASupportSessionAsksThePersonAtTheDevice(t *testing.T) {
	f := newSupportFixture(t, nil)
	fresh := f.session(f.admin, time.Minute)
	start := func(role, session string, body map[string]any) (int, map[string]any) {
		t.Helper()
		body["agent_id"] = f.device("windows")
		return f.call(f.router(f.admin, role, session), http.MethodPost, "/remote-support/sessions", body)
	}

	if status, body := start("operator", "", map[string]any{}); status != http.StatusCreated || body["consent_required"] != true || body["consent_status"] != "pending" {
		t.Errorf("with nothing said about consent = %d %v, want it required and pending", status, body)
	}

	why := "restart the print server"
	for name, try := range map[string]struct {
		role, session string
		notes         string
		status        int
		code          string
	}{
		"an operator":                          {"operator", fresh, why, http.StatusForbidden, "unattended_not_allowed"},
		"an administrator with no reason":      {"admin", fresh, "  ", http.StatusBadRequest, "reason_required"},
		"an administrator with an old factor":  {"admin", f.session(f.admin, 2*time.Hour), why, http.StatusForbidden, "step_up_required"},
		"an administrator who never proved it": {"admin", f.session(f.admin, -1), why, http.StatusForbidden, "step_up_required"},
		"an administrator with no session":     {"admin", "", why, http.StatusForbidden, ""},
	} {
		status, body := start(try.role, try.session, map[string]any{"consent_required": false, "notes": try.notes})
		if status != try.status || (try.code != "" && code(body) != try.code) {
			t.Errorf("without consent, %s = %d %v, want %d %s", name, status, body, try.status, try.code)
		}
	}
	if status, body := start("admin", fresh, map[string]any{"consent_required": false, "notes": why}); status != http.StatusCreated || body["consent_required"] != false {
		t.Errorf("without consent, an administrator with a reason and a fresh factor = %d %v, want 201", status, body)
	}

	// The policy: an operator may read it, an administrator may change it.
	policy := map[string]any{"consent_required": false, "recording_required": false}
	if status, _ := f.call(f.router(f.operator, "operator", ""), http.MethodPut, "/remote-support/policy", policy); status != http.StatusForbidden {
		t.Errorf("an operator changed the policy: %d", status)
	}
	if status, _ := f.call(f.router(f.admin, "admin", fresh), http.MethodPut, "/remote-support/policy", map[string]any{"recording_required": true}); status != http.StatusBadRequest {
		t.Errorf("a policy with no consent_required = %d, want 400", status)
	}
	if status, body := f.call(f.router(f.operator, "operator", ""), http.MethodGet, "/remote-support/policy", nil); status != http.StatusOK || body["consent_required"] != true || body["recording_problem"] != recordingNotConfigured {
		t.Errorf("the default policy = %d %v", status, body)
	}
	if status, body := f.call(f.router(f.admin, "admin", fresh), http.MethodPut, "/remote-support/policy", policy); status != http.StatusOK {
		t.Fatalf("set the policy = %d %v", status, body)
	}
	if status, body := start("operator", "", map[string]any{}); status != http.StatusCreated || body["consent_required"] != false {
		t.Errorf("with consent off in the policy = %d %v", status, body)
	}
	if status, body := start("operator", "", map[string]any{"consent_required": true}); status != http.StatusCreated || body["consent_required"] != true {
		t.Errorf("consent asked for although the policy does not = %d %v", status, body)
	}
}

func TestASupportSessionIsRecordedOrRefused(t *testing.T) {
	f := newSupportFixture(t, nil)
	r := f.router(f.admin, "admin", f.session(f.admin, time.Minute))
	start := func(platform string, body map[string]any) (int, map[string]any) {
		t.Helper()
		body["agent_id"] = f.device(platform)
		return f.call(r, http.MethodPost, "/remote-support/sessions", body)
	}
	require := func(on bool) {
		t.Helper()
		if status, body := f.call(r, http.MethodPut, "/remote-support/policy", map[string]any{"consent_required": true, "recording_required": on}); status != http.StatusOK {
			t.Fatalf("set the policy = %d %v", status, body)
		}
	}

	if status, body := start("windows", map[string]any{"transport": "webrtc"}); status != http.StatusCreated || body["server_recording"] != false {
		t.Errorf("no storage, recording not required = %d %v", status, body)
	}
	require(true)
	if status, body := start("windows", map[string]any{}); status != http.StatusServiceUnavailable || code(body) != recordingNotConfigured {
		t.Errorf("no storage, recording required = %d %v", status, body)
	}

	store, err := newFilesystemRecordingStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.h.SetRecordingStore(store)
	if status, body := start("windows", map[string]any{}); status != http.StatusCreated || body["server_recording"] != true || body["transport"] != "relay" {
		t.Errorf("with storage = %d %v, want a relay session the server records", status, body)
	}
	if status, body := start("windows", map[string]any{"transport": "webrtc"}); status != http.StatusBadRequest || code(body) != "relay_required" {
		t.Errorf("a direct connection the server cannot record = %d %v", status, body)
	}
	if status, body := start("android", map[string]any{}); status != http.StatusCreated || body["transport"] != "webrtc" || body["recording_enabled"] != true {
		t.Errorf("a phone = %d %v, want webrtc recorded by the viewer", status, body)
	}

	f.h.refuseUnencryptedRecording()
	require(false)
	if status, body := start("windows", map[string]any{}); status != http.StatusServiceUnavailable || code(body) != recordingKeyMissing {
		t.Errorf("production storage with no key = %d %v", status, body)
	}
}

// An attended session end to end at the broker: the device is kept out until
// the person allows it, then its frames reach the recording.
func TestAnAttendedSupportSessionRunsAndIsRecorded(t *testing.T) {
	store, err := newFilesystemRecordingStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newSupportFixture(t, store)
	r := f.router(f.admin, "operator", "")
	srv := httptest.NewServer(r)
	defer srv.Close()
	join := func(agent, session string) (*websocket.Conn, int) {
		t.Helper()
		conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/agent/remote-support/sessions/"+session+"/ws",
			http.Header{"X-Agent-ID": {agent}, "X-Auth-Token": {"tok"}})
		if resp == nil {
			t.Fatalf("dial: %v", err)
		}
		return conn, resp.StatusCode
	}

	agent := f.device("windows")
	status, body := f.call(r, http.MethodPost, "/remote-support/sessions", map[string]any{"agent_id": agent})
	if status != http.StatusCreated {
		t.Fatalf("start = %d %v", status, body)
	}
	id := body["id"].(string)
	if _, got := join(agent, id); got != http.StatusForbidden {
		t.Fatalf("the device joined before anyone allowed it: %d", got)
	}
	req := httptest.NewRequest(http.MethodPost, "/agent/remote-support/sessions/"+id+"/consent", strings.NewReader(`{"decision":"grant"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", agent)
	req.Header.Set("X-Auth-Token", "tok")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("consent = %d %s", w.Code, w.Body)
	}
	conn, got := join(agent, id)
	if got != http.StatusSwitchingProtocols {
		t.Fatalf("the device after consent = %d", got)
	}
	defer conn.Close()

	// A keyframe: the flags byte, then a VP8 key frame header for 64x48.
	frame := []byte{1, 0x10, 0, 0, 0x9d, 0x01, 0x2a}
	frame = binary.LittleEndian.AppendUint16(frame, 64)
	frame = binary.LittleEndian.AppendUint16(frame, 48)
	frame = append(frame, "picture"...)
	if err := conn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
	// The viewer cannot close the broker's recording early.
	if status, _ := f.call(r, http.MethodPost, "/remote-support/sessions/"+id+"/recording/finalize", nil); status != http.StatusNotFound {
		t.Errorf("the viewer finalized the broker's recording: %d", status)
	}
	deadline := time.Now().Add(10 * time.Second)
	for f.scalar(`SELECT recording_size_bytes::text FROM remote_support_sessions WHERE id = $1`, id) == "0" {
		if time.Now().After(deadline) {
			t.Fatal("the frame never reached the recording")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status, body := f.call(r, http.MethodPost, "/remote-support/sessions/"+id+"/end", map[string]any{}); status != http.StatusOK {
		t.Fatalf("end = %d %v", status, body)
	}
	rec, _, err := store.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	if data, _ := io.ReadAll(rec); !bytes.HasPrefix(data, []byte("DKIF")) || !bytes.Contains(data, []byte("picture")) {
		t.Errorf("the recording holds %q", data)
	}
	if conn, got := join(agent, id); got == http.StatusSwitchingProtocols {
		conn.Close()
		t.Error("the device joined a session that had ended")
	}

	// A phone's own system asked the person before its agent connects.
	phone := f.device("android")
	_, body = f.call(r, http.MethodPost, "/remote-support/sessions", map[string]any{"agent_id": phone})
	id = body["id"].(string)
	conn2, got := join(phone, id)
	if got != http.StatusSwitchingProtocols {
		t.Fatalf("a phone = %d", got)
	}
	defer conn2.Close()
	if s := f.scalar(`SELECT consent_status FROM remote_support_sessions WHERE id = $1`, id); s != "granted" {
		t.Errorf("a phone's consent is recorded as %q", s)
	}
}
