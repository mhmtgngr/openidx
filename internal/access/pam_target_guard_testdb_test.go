package access

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A PAM entry's target is judged like a published application's, wherever it
// is set and again when it is used: the platform's own addresses are refused,
// a private address passes.
func TestAPamEntrysTargetIsJudged(t *testing.T) {
	f := newExternalPamFixture(t)
	dns := newFakeDNS(map[string]string{
		"host.corp.example":   "10.0.0.20",
		"inward.corp.example": "127.0.0.1",
	})
	pinPublishGuard(t, dns, &fakeNet{})

	body := func(host string) string {
		b, _ := json.Marshal(map[string]any{"name": "tg-" + f.suffix, "entry_type": "ssh",
			"hostname": host, "port": 22, "username": "deploy"})
		return string(b)
	}
	refused := []string{"127.0.0.1", "169.254.169.254", "inward.corp.example", "127.1", "2130706433",
		"[::1]", "unknown.corp.example"}

	t.Run("create", func(t *testing.T) {
		for _, host := range refused {
			if code, resp := f.call(f.admin, http.MethodPost, "/pam/entries", body(host), "admin"); code != http.StatusBadRequest {
				t.Errorf("create at %s: %d %v, want 400", host, code, resp)
			}
		}
		for _, host := range []string{"10.0.0.20", "host.corp.example"} {
			if code, resp := f.call(f.admin, http.MethodPost, "/pam/entries", body(host), "admin"); code != http.StatusCreated {
				t.Errorf("create at %s: %d %v, want 201", host, code, resp)
			}
		}
	})

	row := func(id string) string {
		return f.scalar(`SELECT hostname FROM pam_entries WHERE id = $1`, id)
	}

	t.Run("edit with an edit grant", func(t *testing.T) {
		id := f.entry("tg-edit", "ssh", "direct", 22, "{}")
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id)
		f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
		for _, host := range refused {
			if code, resp := f.call(f.operator, http.MethodPut, "/pam/entries/"+id, body(host)); code != http.StatusBadRequest {
				t.Errorf("edit to %s: %d %v, want 400", host, code, resp)
			}
		}
		if row(id) != "10.0.0.20" {
			t.Errorf("a refused edit moved the entry to %s", row(id))
		}
		if code, resp := f.call(f.operator, http.MethodPut, "/pam/entries/"+id, body("host.corp.example")); code != http.StatusOK {
			t.Errorf("edit to an allowed host: %d %v, want 200", code, resp)
		}
	})

	t.Run("edit of an overlay entry", func(t *testing.T) {
		id := f.entry("tg-overlay", "ssh", "ziti", 22, "{}")
		svc := pamZitiServiceName(id)
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', ziti_service_name = $2 WHERE id = $1`, id, svc)
		ctrl := &hostConfigController{service: svc, address: "10.0.0.20", port: 22}
		f.controller(ctrl)
		for _, host := range []string{"127.0.0.1", "inward.corp.example", "127.1", "metadata.google.internal"} {
			if code, resp := f.call(f.admin, http.MethodPut, "/pam/entries/"+id, body(host), "admin"); code != http.StatusBadRequest {
				t.Errorf("edit to %s: %d %v, want 400", host, code, resp)
			}
		}
		if ctrl.target() != "10.0.0.20:22" || row(id) != "10.0.0.20" {
			t.Errorf("a refused edit reached the overlay (%s) or the row (%s)", ctrl.target(), row(id))
		}
		// A name only the routers can resolve is theirs to resolve.
		if code, resp := f.call(f.admin, http.MethodPut, "/pam/entries/"+id, body("unknown.corp.example"), "admin"); code != http.StatusOK {
			t.Errorf("edit to a name of the site's own: %d %v, want 200", code, resp)
		}
	})

	t.Run("enabling Ziti reach", func(t *testing.T) {
		f.controller(http.NotFoundHandler())
		id := f.entry("tg-enable", "ssh", "direct", 22, "{}")
		f.exec(`UPDATE pam_entries SET hostname = '127.0.0.1' WHERE id = $1`, id)
		enable := func() (int, string) {
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
			})
			r.POST("/pam/entries/:id/ziti/enable", f.svc.handlePamEnableZiti)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/entries/"+id+"/ziti/enable", nil))
			return w.Code, w.Body.String()
		}
		if code, resp := enable(); code != http.StatusBadRequest || !strings.Contains(resp, "target_refused") {
			t.Errorf("enable on a platform address: %d %s, want 400 target_refused", code, resp)
		}
		// An allowed address gets as far as the controller, which refuses here.
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20' WHERE id = $1`, id)
		if code, resp := enable(); code != http.StatusBadGateway {
			t.Errorf("enable on an allowed address: %d %s, want 502 from the controller", code, resp)
		}
	})

	t.Run("launch", func(t *testing.T) {
		id := f.entry("tg-launch", "ssh", "direct", 22, "{}")
		f.exec(`UPDATE pam_entries SET hostname = '127.0.0.1' WHERE id = $1`, id)
		connect := func() (int, map[string]interface{}) {
			return f.call(f.admin, http.MethodPost, "/pam/entries/"+id+"/connect", "{}", "admin")
		}
		if code, resp := connect(); code != http.StatusForbidden || resp["code"] != "target_refused" {
			t.Errorf("launch at a platform address: %d %v, want 403 target_refused", code, resp)
		}
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20' WHERE id = $1`, id)
		if code, resp := connect(); code != http.StatusOK {
			t.Errorf("launch at an allowed address: %d %v, want 200", code, resp)
		}
	})

	// Every launch path refuses it before an approval is spent.
	t.Run("a refused target spends no approval", func(t *testing.T) {
		rdp := f.entry("tg-app", "rdp", "direct", 3389, "{}")
		app := f.scalar(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name)
			VALUES ($1, $2, 'notepad', 'Notepad') RETURNING id::text`, f.org, rdp)
		ssh := f.entry("tg-ws", "ssh", "direct", 22, "{}")
		for id, path := range map[string]string{rdp: "/pam/apps/" + app + "/launch", ssh: "/pam/entries/" + ssh + "/ws"} {
			f.exec(`UPDATE pam_entries SET hostname = '127.0.0.1', require_approval = true, record_session = false WHERE id = $1`, id)
			f.exec(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, reason, status, expires_at)
				VALUES ($1, $2, $3, 'work', 'approved', NOW() + INTERVAL '1 hour')`, f.org, id, f.operator)
			method := http.MethodPost
			if id == ssh {
				method = http.MethodGet
			}
			state := func() string {
				return f.scalar(`SELECT status FROM pam_entry_access_requests WHERE entry_id = $1`, id)
			}
			if code, resp := f.call(f.operator, method, path, ""); code != http.StatusForbidden || resp["code"] != "target_refused" || state() != "approved" {
				t.Errorf("%s at a platform address: %d %v, approval %s; want 403 target_refused, approved", path, code, resp, state())
			}
			f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20' WHERE id = $1`, id)
			// The app opens a session and spends the approval. The terminal gets
			// as far as the credential, which the fixture has none of, and a
			// launch that opens nothing gives its approval back.
			want := "consumed"
			if id == ssh {
				want = "approved"
			}
			code, resp := f.call(f.operator, method, path, "")
			if resp["code"] == "target_refused" || state() != want || (id == ssh && resp["error"] != "invalid credential for ssh") {
				t.Errorf("%s at an allowed address: %d %v, approval %s; want %s", path, code, resp, state(), want)
			}
		}
	})

	t.Run("the connection check of an assistant", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		for _, host := range []string{"127.0.0.1", "inward.corp.example"} {
			if open, looked := dialProbe(f.octx(), host, port); open || looked {
				t.Errorf("probe of %s: open=%v looked=%v, want no answer", host, open, looked)
			}
		}
		// An allowed address is dialed; this network has no route to it.
		if open, looked := dialProbe(f.octx(), "10.0.0.20", port); open || !looked {
			t.Errorf("probe of an allowed address: open=%v looked=%v, want closed", open, looked)
		}
	})

	t.Run("an unresolved overlay name while the routers are unknown", func(t *testing.T) {
		if err := pamTargetRefusal(f.octx(), "unknown.corp.example", true); err != nil {
			t.Errorf("with a complete list: %v", err)
		}
		staleRouterHosts(t)
		publishZitiOff.Store(false)
		defer publishZitiOff.Store(true)
		if err := pamTargetRefusal(f.octx(), "unknown.corp.example", true); !publishUnverifiableRefusal(err) {
			t.Errorf("with the router hosts unread: %v, want unverifiable", err)
		}
	})

	t.Run("this service's own SSH connections", func(t *testing.T) {
		for host, want := range map[string]bool{"127.0.0.1": true, "10.0.0.20": false} {
			_, err := f.svc.dialPamTargetSSH(f.octx(), &pamLaunchEntry{Hostname: host, Port: 22, ReachMode: "direct"}, nil)
			if err == nil {
				t.Fatalf("dial %s: no error from a network with no routes", host)
			}
			if got := strings.Contains(err.Error(), "is not allowed"); got != want {
				t.Errorf("dial %s: %v; refused = %v, want %v", host, err, got, want)
			}
		}
	})

	t.Run("import", func(t *testing.T) {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
			c.Set("user_id", f.admin)
		})
		r.POST("/pam/import", f.svc.handlePamImportRDM)
		export, _ := json.Marshal([]map[string]any{
			{"Name": "in-" + f.suffix, "ConnectionType": "SSHShell", "Host": "127.0.0.1"},
			{"Name": "out-" + f.suffix, "ConnectionType": "SSHShell", "Host": "10.0.0.20"},
		})
		b, _ := json.Marshal(map[string]any{"data": string(export)})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/import", strings.NewReader(string(b))))
		if w.Code != http.StatusOK {
			t.Fatalf("import: %d %s", w.Code, w.Body.String())
		}
		count := func(name string) string {
			return f.scalar(`SELECT count(*)::text FROM pam_entries WHERE org_id = $1 AND name = $2`, f.org, name+f.suffix)
		}
		if count("in-") != "0" || count("out-") != "1" {
			t.Errorf("imported: platform target %s, allowed target %s; want 0 and 1: %s", count("in-"), count("out-"), w.Body.String())
		}
	})
}
