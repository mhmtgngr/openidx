package access

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/vault"
)

// hostConfigController is a controller that holds one service and its host.v1
// config, and can be told to refuse the change.
type hostConfigController struct {
	mu      sync.Mutex
	service string
	address string
	port    int
	refuse  bool
	// meanwhile runs once, when the first change has been made.
	meanwhile func()
}

func (h *hostConfigController) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services"):
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]string{"id": "svc-1", "name": h.service}}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services/svc-1"):
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"configs": []string{"cfg-1"}}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/configs"):
		_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"pagination": map[string]any{"totalCount": 1}},
			"data": []any{map[string]any{"id": "cfg-1", "name": h.service + "-host",
				"data": map[string]any{"protocol": "tcp", "address": h.address, "port": h.port}}}})
	case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/configs/cfg-1"):
		if h.refuse {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var body struct {
			Data struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"data"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		h.address, h.port = body.Data.Address, body.Data.Port
		if f := h.meanwhile; f != nil {
			h.meanwhile = nil
			f()
		}
		_, _ = w.Write([]byte(`{"data":{}}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (h *hostConfigController) target() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.address + ":" + strconv.Itoa(h.port)
}

// Changing the address of an entry on the overlay moves the routers' target
// with it; a controller that cannot be changed leaves the entry as it was.
func TestEditingAnOverlayEntrysAddressMovesTheOverlayTarget(t *testing.T) {
	f := newExternalPamFixture(t)
	id := f.entry("rt", "ssh", "ziti", 22, "{}")
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET hostname = '192.0.2.10', ziti_service_name = $2 WHERE id = $1`, id, svc)

	ctrl := &hostConfigController{service: svc, address: "192.0.2.10", port: 22}
	f.controller(ctrl)
	put := func(host string, port int) int { return f.putAddress(id, host, port, "") }
	row := func() string {
		return f.scalar(`SELECT hostname || ':' || port::text FROM pam_entries WHERE id = $1`, id)
	}

	if code := put("192.0.2.20", 2222); code != http.StatusOK {
		t.Fatalf("change of address: %d, want 200", code)
	}
	if row() != "192.0.2.20:2222" || ctrl.target() != "192.0.2.20:2222" {
		t.Errorf("row %s, overlay %s; want both at 192.0.2.20:2222", row(), ctrl.target())
	}

	ctrl.refuse = true
	if code := put("192.0.2.30", 2222); code != http.StatusBadGateway {
		t.Errorf("change the controller refuses: %d, want 502", code)
	}
	if row() != "192.0.2.20:2222" {
		t.Errorf("a refused change moved the row to %s", row())
	}
	// Nothing moves, so the controller is not needed.
	if code := put("192.0.2.20", 2222); code != http.StatusOK {
		t.Errorf("edit that keeps the address: %d, want 200", code)
	}

	f.svc.zitiProvider = NewZitiProvider()
	if code := put("192.0.2.30", 2222); code != http.StatusServiceUnavailable {
		t.Errorf("change with no controller: %d, want 503", code)
	}
	if row() != "192.0.2.20:2222" {
		t.Errorf("a refused change moved the row to %s", row())
	}
}

// controller connects the service to a fake OpenZiti controller.
func (f *externalPamFixture) controller(h http.Handler) {
	srv := httptest.NewServer(h)
	f.t.Cleanup(srv.Close)
	zm := &ZitiManager{cfg: MockConfig(f.t), logger: zap.NewNop(), db: f.db, mgmtToken: "t", mgmtClient: srv.Client()}
	zm.cfg.ZitiCtrlURL = srv.URL
	f.svc.zitiProvider = newZitiProviderWith(zm)
}

func (f *externalPamFixture) putAddress(id, host string, port int, folder string) int {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"name": "rt-" + f.suffix, "entry_type": "ssh",
		"hostname": host, "port": port, "username": "deploy", "folder_id": folder})
	code, _ := f.call(f.admin, http.MethodPut, "/pam/entries/"+id, string(body), "admin")
	return code
}

// A change of address that is not saved leaves the routers at the address the
// row holds, whether the save failed or somebody else moved the entry first.
func TestAnUnsavedChangeOfAddressLeavesTheOverlayAtTheRowsTarget(t *testing.T) {
	f := newExternalPamFixture(t)
	id := f.entry("rt-lost", "ssh", "ziti", 22, "{}")
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET hostname = '192.0.2.10', ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "192.0.2.10", port: 22}
	f.controller(ctrl)
	row := func() string {
		return f.scalar(`SELECT hostname || ':' || port::text FROM pam_entries WHERE id = $1`, id)
	}

	// No such folder: the database refuses the save.
	if code := f.putAddress(id, "192.0.2.20", 22, "7f2f5b1e-3f0b-4c58-8a39-0d6a4b1c2d3e"); code != http.StatusInternalServerError {
		t.Errorf("a save the database refuses: %d, want 500", code)
	}
	if row() != "192.0.2.10:22" || ctrl.target() != "192.0.2.10:22" {
		t.Errorf("after a failed save: row %s, overlay %s; want both at 192.0.2.10:22", row(), ctrl.target())
	}

	ctrl.meanwhile = func() {
		f.exec(`UPDATE pam_entries SET hostname = '192.0.2.40' WHERE id = $1`, id)
	}
	if code := f.putAddress(id, "192.0.2.30", 22, ""); code != http.StatusConflict {
		t.Errorf("an entry moved meanwhile: %d, want 409", code)
	}
	if row() != "192.0.2.40:22" || ctrl.target() != "192.0.2.40:22" {
		t.Errorf("after a lost race: row %s, overlay %s; want both at 192.0.2.40:22", row(), ctrl.target())
	}
}

// Two people changing one entry's address at the same moment leave the row and
// the routers at the same address.
func TestConcurrentChangesOfAddressDoNotSplitRowAndOverlay(t *testing.T) {
	f := newExternalPamFixture(t)
	id := f.entry("rt-race", "ssh", "ziti", 22, "{}")
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET hostname = '192.0.2.10', ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "192.0.2.10", port: 22}
	f.controller(ctrl)
	for round := 0; round < 5; round++ {
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f.putAddress(id, "192.0.2."+strconv.Itoa(20+10*round+i), 22, "")
			}()
		}
		wg.Wait()
		if got := f.scalar(`SELECT hostname || ':' || port::text FROM pam_entries WHERE id = $1`, id); got != ctrl.target() {
			t.Fatalf("round %d: row %s, overlay %s", round, got, ctrl.target())
		}
	}
}

// A route's entry takes its address from the route. On the overlay the routers'
// target goes with it, or the entry stays as it was.
func TestAMovedRoutesOverlayEntryMovesTheOverlayTarget(t *testing.T) {
	f := newExternalPamFixture(t)
	route := f.scalar(`INSERT INTO proxy_routes (org_id, name, from_url, to_url, enabled)
		VALUES ($1, $2, $3, 'ssh://192.0.2.10:22', true) RETURNING id::text`,
		f.org, "rt-route-"+f.suffix, "https://rt-route-"+f.suffix+".example.test")
	f.exec(`INSERT INTO guacamole_connections (route_id, org_id, guacamole_connection_id, protocol, hostname, port)
		VALUES ($1, $2, $3, 'ssh', '192.0.2.10', 22)`, route, f.org, "guac-rt-"+f.suffix)
	id, err := f.svc.syncRouteEntry(f.octx(), f.org, route)
	if err != nil {
		t.Fatal(err)
	}
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET reach_mode = 'ziti', ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "192.0.2.10", port: 22}
	f.controller(ctrl)
	row := func() string {
		return f.scalar(`SELECT hostname || ':' || port::text FROM pam_entries WHERE id = $1`, id)
	}

	f.exec(`UPDATE guacamole_connections SET hostname = '192.0.2.20' WHERE route_id = $1`, route)
	if _, err := f.svc.syncRouteEntry(f.octx(), f.org, route); err != nil {
		t.Fatal(err)
	}
	if row() != "192.0.2.20:22" || ctrl.target() != "192.0.2.20:22" {
		t.Errorf("row %s, overlay %s; want both at 192.0.2.20:22", row(), ctrl.target())
	}

	f.exec(`UPDATE guacamole_connections SET hostname = '192.0.2.30' WHERE route_id = $1`, route)
	ctrl.refuse = true
	if _, err := f.svc.syncRouteEntry(f.octx(), f.org, route); err == nil {
		t.Error("the entry was moved with a controller that refused the change")
	}
	f.svc.zitiProvider = NewZitiProvider()
	if _, err := f.svc.syncRouteEntry(f.octx(), f.org, route); err == nil {
		t.Error("the entry was moved with no controller")
	}
	if row() != "192.0.2.20:22" || ctrl.target() != "192.0.2.20:22" {
		t.Errorf("after refused moves: row %s, overlay %s; want both at 192.0.2.20:22", row(), ctrl.target())
	}
}

// Ziti reach is not enabled for an address the entry has left meanwhile.
func TestEnablingZitiReachRefusesAnEntryMovedMeanwhile(t *testing.T) {
	f := newExternalPamFixture(t)
	var meanwhile func()
	f.controller(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			if fn := meanwhile; fn != nil {
				meanwhile = nil
				fn()
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"x"}}`))
		case strings.HasSuffix(r.URL.Path, "/services/x"):
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	r := f.router(f.admin, "admin")
	r.POST("/enable/:id", f.svc.handlePamEnableZiti)
	enable := func(id string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/enable/"+id, nil))
		return w.Code
	}
	still, moving := f.entry("en-still", "ssh", "direct", 22, "{}"), f.entry("en-moving", "ssh", "direct", 22, "{}")
	if code := enable(still); code != http.StatusOK {
		t.Fatalf("enable: %d, want 200", code)
	}
	meanwhile = func() { f.exec(`UPDATE pam_entries SET hostname = '192.0.2.40' WHERE id = $1`, moving) }
	if code := enable(moving); code != http.StatusInternalServerError {
		t.Errorf("enable for an address the entry left: %d, want 500", code)
	}
	if got := f.scalar(`SELECT reach_mode FROM pam_entries WHERE id = $1`, moving); got != "direct" {
		t.Errorf("the moved entry is on %s reach, want direct", got)
	}
}

// A save that is refused leaves the vault as it was: no new version of the
// entry's secret, and no secret for an entry that had none.
func TestARefusedSaveLeavesNoNewSecret(t *testing.T) {
	f := newExternalPamFixture(t)
	ring, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: base64.StdEncoding.EncodeToString([]byte("pam-retarget-test-kek-0123456789")),
	})
	if err != nil {
		t.Fatal(err)
	}
	vaultSvc, err := vault.NewService(f.db, ring, nil, time.Minute, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	f.svc.SetVaultService(vaultSvc)
	id := f.entry("rt-secret", "ssh", "ziti", 22, "{}")
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET hostname = '192.0.2.10', ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "192.0.2.10", port: 22}
	f.controller(ctrl)
	put := func(folder string) int {
		body, _ := json.Marshal(map[string]any{"name": "rt-" + f.suffix, "entry_type": "ssh",
			"hostname": "192.0.2.20", "port": 22, "folder_id": folder, "secret": "s3cret-" + folder})
		code, _ := f.call(f.admin, http.MethodPut, "/pam/entries/"+id, string(body), "admin")
		return code
	}
	const noFolder = "7f2f5b1e-3f0b-4c58-8a39-0d6a4b1c2d3e"
	versions := func() string {
		return f.scalar(`SELECT count(*)::text FROM vault_secret_versions v JOIN vault_secrets s ON s.id = v.secret_id
			WHERE s.name = 'pam:' || $1`, id)
	}

	if code := put(noFolder); code != http.StatusInternalServerError {
		t.Fatalf("a save the database refuses: %d, want 500", code)
	}
	if got := versions(); got != "0" {
		t.Errorf("a refused save of an entry with no secret left %s versions", got)
	}
	if code := put(""); code != http.StatusOK || versions() != "1" {
		t.Fatalf("the first secret: %d, %s versions; want 200 and 1", code, versions())
	}
	if code := put(noFolder); code != http.StatusInternalServerError || versions() != "1" {
		t.Errorf("a refused rotation: %d, %s versions; want 500 and 1", code, versions())
	}
	f.exec(`UPDATE pam_entries SET hostname = '192.0.2.10' WHERE id = $1`, id)
	ctrl.address = "192.0.2.10"
	ctrl.meanwhile = func() { f.exec(`UPDATE pam_entries SET hostname = '192.0.2.40' WHERE id = $1`, id) }
	if code := put(""); code != http.StatusConflict || versions() != "1" {
		t.Errorf("a rotation that lost a race: %d, %s versions; want 409 and 1", code, versions())
	}
	// The database can still refuse at the commit, after everything is written.
	fn := "refuse_commit_" + f.suffix
	f.exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
	f.exec(`CREATE CONSTRAINT TRIGGER ` + fn + ` AFTER UPDATE ON pam_entries DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW WHEN (NEW.id = '` + id + `') EXECUTE FUNCTION ` + fn + `()`)
	code := put("")
	f.exec(`DROP FUNCTION ` + fn + ` CASCADE`)
	if code != http.StatusInternalServerError || versions() != "1" {
		t.Errorf("a rotation refused at the commit: %d, %s versions; want 500 and 1", code, versions())
	}
	if code := put(""); code != http.StatusOK || versions() != "2" {
		t.Errorf("a rotation: %d, %s versions; want 200 and 2", code, versions())
	}
}

// An entry whose address changed before the overlay followed it still has the
// old target on the controller. The reconcile points it at the row's address
// and records that; it does not write a target that may not be reached.
func TestTheReconcileRepairsAnOverlayEntrysTarget(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(nil), &fakeNet{})
	id := f.entry("rt-repair", "ssh", "ziti", 22, "{}")
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "10.0.0.10", port: 22}
	f.controller(ctrl)
	f.svc.ziti().initialized = true
	rec := NewZitiReconciler(f.db, zap.NewNop(), f.svc.zitiProvider, "")
	pass := func() { rec.reconcileOnce(context.Background()) }
	audits := func() string {
		return f.scalar(`SELECT count(*)::text FROM unified_audit_events
			WHERE event_type = 'pam.overlay_target_repaired' AND org_id = $1 AND details->>'entry_id' = $2`, f.org, id)
	}

	ctrl.refuse = true
	pass()
	if ctrl.target() != "10.0.0.10:22" || audits() != "0" {
		t.Errorf("a controller that refuses: %s, %s audit rows", ctrl.target(), audits())
	}
	ctrl.refuse = false
	pass()
	if ctrl.target() != "10.0.0.20:22" || audits() != "1" {
		t.Errorf("after the pass: %s, %s audit rows; want the row's target and 1", ctrl.target(), audits())
	}
	pass()
	if audits() != "1" {
		t.Errorf("a config that agrees was repaired again: %s audit rows", audits())
	}
	f.exec(`UPDATE pam_entries SET hostname = '127.0.0.1' WHERE id = $1`, id)
	pass()
	if ctrl.target() != "10.0.0.20:22" || audits() != "1" {
		t.Errorf("a platform address: %s, %s audit rows; want the target left alone", ctrl.target(), audits())
	}
	// An entry that is not a PAM service of this kind is not touched.
	f.exec(`UPDATE pam_entries SET hostname = '10.0.0.30', ziti_service_name = 'a-route' WHERE id = $1`, id)
	ctrl.service = "a-route"
	pass()
	if ctrl.target() != "10.0.0.20:22" {
		t.Errorf("another service's config was changed to %s", ctrl.target())
	}
}
