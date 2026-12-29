package access

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A setting that moves the connection or writes on the broker is refused when
// it is saved; an RDP gateway is an administrator's, on an entry with direct
// reach, to an address that may be reached.
func TestAPamEntrysSettingsAreRefusedWhenSavedAndDroppedAtLaunch(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{"gw.corp.example": "10.0.0.30"}), &fakeNet{})
	body := func(settings map[string]any) string {
		b, _ := json.Marshal(map[string]any{"name": "gs-" + f.suffix, "entry_type": "rdp",
			"hostname": "10.0.0.20", "port": 3389, "settings": settings})
		return string(b)
	}
	stored := func(id, key string) string {
		return f.scalar(`SELECT COALESCE(settings->>$2, '') FROM pam_entries WHERE id = $1`, id, key)
	}
	entry := func(reach string) string {
		id := f.entry("gs-"+reach, "rdp", reach, 3389, "{}")
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', ziti_service_name = $2, allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id, pamZitiServiceName(id))
		f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
		return id
	}
	put := func(user, id string, settings map[string]any, roles ...string) (int, map[string]interface{}) {
		return f.call(user, http.MethodPut, "/pam/entries/"+id, body(settings), roles...)
	}

	direct := entry("direct")
	for _, key := range []string{"password", "private-key", "ignore-cert", "disable-copy", "enable-drive", "drive-path",
		"enable-sftp", "disable-gfx", "load-balance-info", "preconnection-blob", "dest-host", "reverse-connect",
		"wol-send-packet", "audio-servername", "enable-printing", "static-channels", "sftp-hostname",
		"recording-path", "recording-exclude-output", "typescript-path", "hostname", "disable-auth"} {
		settings := map[string]any{key: "true"}
		if code, resp := f.call(f.admin, http.MethodPost, "/pam/entries", body(settings), "admin"); code != http.StatusBadRequest {
			t.Errorf("create with %s: %d %v, want 400", key, code, resp)
		}
		if code, resp := put(f.admin, direct, settings, "admin"); code != http.StatusBadRequest {
			t.Errorf("edit adding %s: %d %v, want 400", key, code, resp)
		}
	}
	// What an entry already holds does not stop it being saved; it is never
	// applied.
	f.exec(`UPDATE pam_entries SET settings = '{"wol-send-packet":"true"}' WHERE id = $1`, direct)
	if code, resp := put(f.admin, direct, map[string]any{"wol-send-packet": "true", "color-depth": "16"}, "admin"); code != http.StatusOK {
		t.Errorf("edit keeping a stored setting: %d %v, want 200", code, resp)
	}

	gateway := map[string]any{"gateway-hostname": "gw.corp.example", "gateway-port": "443"}
	if code, resp := put(f.operator, direct, gateway); code != http.StatusForbidden {
		t.Errorf("an editor adds a gateway: %d %v, want 403", code, resp)
	}
	if code, resp := put(f.operator, direct, map[string]any{"password-regex": "."}); code != http.StatusForbidden {
		t.Errorf("an editor changes where the password is typed: %d %v, want 403", code, resp)
	}
	if code, resp := put(f.admin, direct, map[string]any{"gateway-hostname": "127.0.0.1"}, "admin"); code != http.StatusBadRequest {
		t.Errorf("a gateway at a platform address: %d %v, want 400", code, resp)
	}
	if code, resp := put(f.admin, direct, gateway, "admin"); code != http.StatusOK {
		t.Errorf("an administrator adds a gateway: %d %v, want 200", code, resp)
	}
	if stored(direct, "gateway-hostname") != "gw.corp.example" {
		t.Errorf("gateway stored as %q", stored(direct, "gateway-hostname"))
	}
	// An editor may save the entry with the gateway as it is.
	if code, resp := put(f.operator, direct, gateway); code != http.StatusOK {
		t.Errorf("an editor keeps the gateway: %d %v, want 200", code, resp)
	}
	// Without its gateway the entry's hostname is resolved and reached from the
	// broker's own network, which can be another machine.
	for what, settings := range map[string]map[string]any{
		"leaves out the gateway": {"gateway-port": "443"},
		"empties the gateway":    {"gateway-hostname": "", "gateway-port": "443"},
		"sends no settings":      nil,
	} {
		if code, resp := put(f.operator, direct, settings); code != http.StatusForbidden || resp["code"] != "entry_policy_admin_only" {
			t.Errorf("an editor %s: %d %v, want 403 entry_policy_admin_only", what, code, resp)
		}
		if got := stored(direct, "gateway-hostname"); got != "gw.corp.example" {
			t.Errorf("an editor %s: gateway stored as %q", what, got)
			f.exec(`UPDATE pam_entries SET settings = '{"gateway-hostname":"gw.corp.example","gateway-port":"443"}' WHERE id = $1`, direct)
		}
	}
	if code, resp := put(f.admin, direct, nil, "admin"); code != http.StatusOK || stored(direct, "gateway-hostname") != "" {
		t.Errorf("an administrator removes the gateway: %d %v, want 200", code, resp)
	}
	if code, resp := put(f.admin, direct, gateway, "admin"); code != http.StatusOK {
		t.Errorf("an administrator puts the gateway back: %d %v, want 200", code, resp)
	}

	overlay := entry("ziti")
	if code, resp := put(f.admin, overlay, gateway, "admin"); code != http.StatusBadRequest {
		t.Errorf("a gateway on an overlay entry: %d %v, want 400", code, resp)
	}

	// Launch.
	connect := func(id string) (int, map[string]interface{}) {
		return f.call(f.admin, http.MethodPost, "/pam/entries/"+id+"/connect", "{}", "admin")
	}
	if code, resp := connect(direct); code != http.StatusOK {
		t.Fatalf("launch through a gateway: %d %v", code, resp)
	}
	if got := f.broker.conn("pam-" + direct).Params["gateway-hostname"]; got != "gw.corp.example" {
		t.Errorf("direct launch: gateway-hostname %q", got)
	}
	f.exec(`UPDATE pam_entries SET settings = '{"gateway-hostname":"127.0.0.1"}' WHERE id = $1`, direct)
	if code, resp := connect(direct); code != http.StatusForbidden || resp["code"] != "target_refused" {
		t.Errorf("a stored gateway at a platform address: %d %v, want 403 target_refused", code, resp)
	}
	f.exec(`UPDATE pam_entries SET settings = '{"gateway-hostname":"gw.corp.example","wol-send-packet":"true"}' WHERE id = $1`, overlay)
	if code, resp := connect(overlay); code != http.StatusOK {
		t.Fatalf("overlay launch: %d %v", code, resp)
	}
	params := f.broker.conn("pam-" + overlay).Params
	if params["gateway-hostname"] != "" || params["wol-send-packet"] != "" {
		t.Errorf("overlay launch sent %q and %q", params["gateway-hostname"], params["wol-send-packet"])
	}

	// Ziti reach is not enabled over a gateway.
	f.exec(`UPDATE pam_entries SET settings = '{"gateway-hostname":"gw.corp.example"}' WHERE id = $1`, direct)
	f.controller(http.NotFoundHandler())
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
	})
	r.POST("/pam/entries/:id/ziti/enable", f.svc.handlePamEnableZiti)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/entries/"+direct+"/ziti/enable", nil))
	if w.Code != http.StatusConflict {
		t.Errorf("enable over a gateway: %d %s, want 409", w.Code, w.Body.String())
	}
}
