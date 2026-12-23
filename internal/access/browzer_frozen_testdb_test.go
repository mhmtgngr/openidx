package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// Slice 0 (BrowZer is frozen, ADR 0005). Three more rules are pinned here,
// each with the allowed side next to the refused side:
//
//  1. Every request that would make a route a BrowZer route is refused with a
//     4xx while the install's flag is off, not only quick create: the feature
//     endpoint, the service endpoint under /ziti/browzer and app publish.
//  2. A failed overlay step rolls back the controller side of an imperatively
//     created Ziti service, which carries no route id and is found by name.
//  3. The rollback finishes even when the request that asked for it was
//     cancelled (the client or the gateway went away mid-step).

const browzerOffMessage = "not enabled on this install (ADR 0005)"

// callHandler sends one request through a handler and returns the status and
// the error text the handler answered, if any.
func callHandler(t *testing.T, ctx context.Context, h func(*gin.Context), method, path, body string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	c.Request.Header.Set("Content-Type", "application/json")
	h(c)
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.Error
}

// TestBrowZerEnableEntryPointsRefuseWhileBrowZerIsOff: with the flag off, each
// entry point that enables BrowZer on a route answers 400 with the freeze
// message. With the flag on, the same request is not refused for the flag, so
// the refusal is about BrowZer and not about the request.
func TestBrowZerEnableEntryPointsRefuseWhileBrowZerIsOff(t *testing.T) {
	orgCtx := orgctx.With(context.Background(), orgctx.Org{ID: "00000000-0000-0000-0000-000000000010"})

	entries := []struct {
		name    string
		handler func(*Service) func(*gin.Context)
		method  string
		path    string
		body    string
	}{
		{
			name:    "feature endpoint",
			handler: func(s *Service) func(*gin.Context) { return s.handleEnableBrowZerFeature },
			method:  http.MethodPost, path: "/api/v1/access/services/route-1/features/browzer/enable", body: "{}",
		},
		{
			name:    "ziti service endpoint",
			handler: func(s *Service) func(*gin.Context) { return s.handleEnableBrowZerOnService },
			method:  http.MethodPost, path: "/api/v1/access/ziti/browzer/services/svc-1/enable", body: `{"domain":"app.example.test"}`,
		},
		{
			name:    "install-wide enable",
			handler: func(s *Service) func(*gin.Context) { return s.handleEnableBrowZer },
			method:  http.MethodPost, path: "/api/v1/access/ziti/browzer/enable", body: "{}",
		},
		{
			name:    "app publish with enable_browzer",
			handler: func(s *Service) func(*gin.Context) { return s.handlePublishPaths },
			method:  http.MethodPost, path: "/api/v1/access/apps/app-1/publish-paths", body: `{"path_ids":["p-1"],"enable_browzer":true}`,
		},
	}

	for _, e := range entries {
		t.Run(e.name, func(t *testing.T) {
			f := newQuickCreateFixture(t, false, true)
			code, msg := callHandler(t, orgCtx, e.handler(f.s), e.method, e.path, e.body)
			if code != http.StatusBadRequest || !strings.Contains(msg, browzerOffMessage) {
				t.Fatalf("with BrowZer off: status %d (%q), want 400 with the freeze message", code, msg)
			}

			// Allowed side: the same request on an install with BrowZer on is not
			// refused for the flag. The request then fails for some other reason
			// (no route, no controller), which is not the freeze message.
			on := newQuickCreateFixture(t, true, true)
			code, msg = callHandler(t, orgCtx, e.handler(on.s), e.method, e.path, e.body)
			if strings.Contains(msg, browzerOffMessage) {
				t.Fatalf("with BrowZer on the request is still refused for the flag: status %d (%q)", code, msg)
			}
		})
	}
}

// TestRollbackFinishesWhenTheRequestWasCancelled: the route was written, and
// the request that asked for the rollback is already cancelled. The route row
// must still be removed. The allowed side is the same rollback on a live
// request, which removes it too.
func TestRollbackFinishesWhenTheRequestWasCancelled(t *testing.T) {
	f := newQuickCreateFixture(t, false, true)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	live := "rb-live-" + suffix
	if code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test"}`, live, live)); code != http.StatusCreated {
		t.Fatalf("setup: status %d (%v)", code, body)
	}
	cancelled := "rb-cancelled-" + suffix
	if code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test"}`, cancelled, cancelled)); code != http.StatusCreated {
		t.Fatalf("setup: status %d (%v)", code, body)
	}

	routeID := func(name string) string {
		var id string
		if err := f.s.db.Pool.QueryRow(f.ctx,
			`SELECT id::text FROM proxy_routes WHERE name=$1 AND org_id=$2::uuid`, name, f.org).Scan(&id); err != nil {
			t.Fatalf("find route %s: %v", name, err)
		}
		return id
	}

	// Allowed side: a live request.
	liveCtx := orgctx.With(f.ctx, orgctx.Org{ID: f.org})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil).WithContext(liveCtx)
	f.s.discardQuickCreate(c, routeID(live), f.org, "openidx-"+live, false, false)
	if routes, _ := f.rows(live); routes != 0 {
		t.Fatalf("the rollback of a live request left %d route row(s)", routes)
	}

	// Refused side: the request is cancelled before the rollback runs.
	cancelCtx, cancel := context.WithCancel(liveCtx)
	cancel()
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil).WithContext(cancelCtx)
	f.s.discardQuickCreate(c, routeID(cancelled), f.org, "openidx-"+cancelled, false, false)
	if routes, _ := f.rows(cancelled); routes != 0 {
		t.Fatalf("a rollback on a cancelled request left %d route row(s)", routes)
	}
}

// zitiControllerLog is a fake Ziti management API that records the services it
// creates and the services it deletes, by id.
type zitiControllerLog struct {
	mu      sync.Mutex
	created map[string]string // service name -> controller id
	deleted []string
}

func newFakeZitiControllerLog(t *testing.T) (*zitiControllerLog, string) {
	t.Helper()
	log := &zitiControllerLog{created: map[string]string{}}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		defer log.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/authenticate"):
			_, _ = w.Write([]byte(`{"data":{"token":"t"}}`))
		case r.Method == http.MethodPost:
			n++
			id := fmt.Sprintf("ctrl-%d", n)
			if strings.HasSuffix(r.URL.Path, "/services") {
				var body struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				log.created[body.Name] = id
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"data":{"id":%q}}`, id)
		case r.Method == http.MethodDelete:
			log.deleted = append(log.deleted, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	return log, srv.URL
}

func (z *zitiControllerLog) deletedID(id string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, d := range z.deleted {
		if d == id {
			return true
		}
	}
	return false
}

func (z *zitiControllerLog) createdID(name string) (string, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	id, ok := z.created[name]
	return id, ok
}

// TestQuickCreateRemovesAnImperativeZitiServiceWhenABrowZerStepFails: imperative
// mode, a controller that answers. The Ziti step creates the service with no
// route id, and the BrowZer write is refused by the database. The answer is an
// error status, and the controller's service is deleted by its name; the
// ziti_services row is gone too. The allowed side is the Ziti-only request on
// the same controller, which keeps its service.
func TestQuickCreateRemovesAnImperativeZitiServiceWhenABrowZerStepFails(t *testing.T) {
	f := newQuickCreateFixture(t, true, false)
	ctrl, url := newFakeZitiControllerLog(t)
	zm := newTestZitiManager(t, url)
	zm.db = f.s.db
	f.s.zitiProvider = newZitiProviderWith(zm)
	f.s.featureManager.SetZitiManager(zm)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	if _, err := f.s.db.Pool.Exec(f.ctx, `
		CREATE OR REPLACE FUNCTION test_refuse_browzer_feature() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'injected: browzer feature write refused'; END
		$$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("install fault function: %v", err)
	}
	if _, err := f.s.db.Pool.Exec(f.ctx, `
		CREATE TRIGGER test_refuse_browzer BEFORE UPDATE ON service_features
		FOR EACH ROW WHEN (NEW.feature_name = 'browzer' AND NEW.enabled)
		EXECUTE FUNCTION test_refuse_browzer_feature()`); err != nil {
		t.Fatalf("install fault trigger: %v", err)
	}

	name := "imp-" + suffix
	code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true,"browzer_enabled":true}`, name, name))
	if code < 500 || code > 599 {
		t.Fatalf("a failed BrowZer step answered %d (%v), want a 5xx", code, body)
	}
	if routes, features := f.rows(name); routes != 0 || features != 0 {
		t.Errorf("a failed BrowZer step left %d route(s) and %d feature row(s)", routes, features)
	}
	svcID, created := ctrl.createdID("openidx-" + name)
	if !created {
		t.Fatalf("the Ziti step did not create the controller service (fake saw none)")
	}
	if !ctrl.deletedID(svcID) {
		t.Errorf("the controller service %s was not deleted after the failed step", svcID)
	}
	var rowsLeft int
	if err := f.s.db.Pool.QueryRow(f.ctx,
		`SELECT COUNT(*) FROM ziti_services WHERE name=$1 AND org_id=$2::uuid`, "openidx-"+name, f.org).Scan(&rowsLeft); err != nil {
		t.Fatalf("count ziti_services: %v", err)
	}
	if rowsLeft != 0 {
		t.Errorf("%d ziti_services row(s) still name the removed service", rowsLeft)
	}

	// Allowed side: the fault is removed and a Ziti-only request on the same
	// controller is published, and its service is not deleted.
	if _, err := f.s.db.Pool.Exec(f.ctx, `DROP TRIGGER test_refuse_browzer ON service_features`); err != nil {
		t.Fatalf("remove fault trigger: %v", err)
	}
	ok := "imp-ok-" + suffix
	code, body = f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true}`, ok, ok))
	if code != http.StatusCreated {
		t.Fatalf("the Ziti-only request on the same controller: status %d (%v), want 201", code, body)
	}
	okID, okCreated := ctrl.createdID("openidx-" + ok)
	if !okCreated || ctrl.deletedID(okID) {
		t.Errorf("the published Ziti service was not kept (created=%v, deleted=%v)", okCreated, ctrl.deletedID(okID))
	}
}

// TestQuickCreateRollbackKeepsAZitiServiceItDidNotMake: the rollback deletes a
// controller service by its name, so it may only do that for a service this
// request made. A name the same organization already records, or one that only
// the controller holds, is somebody else's: the failed request removes its own
// route and leaves the service alone. The allowed side (a service the request
// made is deleted) is TestQuickCreateRemovesAnImperativeZitiServiceWhenABrowZerStepFails.
func TestQuickCreateRollbackKeepsAZitiServiceItDidNotMake(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recorded bool // the organization has a ziti_services row for the name
	}{
		{name: "recorded by this organization", recorded: true},
		{name: "held by the controller only", recorded: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newQuickCreateFixture(t, false, false)
			app := fmt.Sprintf("held-%d", time.Now().UnixNano())
			svcName := "openidx-" + app

			var mu sync.Mutex
			var deleted []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(r.URL.Path, "/authenticate"):
					_, _ = w.Write([]byte(`{"data":{"token":"t"}}`))
				case r.Method == http.MethodPost:
					// The controller refuses a second entity with a taken name.
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":{"code":"COULD_NOT_VALIDATE"}}`))
				case r.Method == http.MethodDelete:
					deleted = append(deleted, r.URL.Path)
					_, _ = w.Write([]byte(`{"data":{}}`))
				case strings.HasSuffix(r.URL.Path, "/services"):
					_, _ = fmt.Fprintf(w, `{"data":[{"id":"held-1","name":%q}]}`, svcName)
				default:
					_, _ = w.Write([]byte(`{"data":[]}`))
				}
			}))
			t.Cleanup(srv.Close)
			zm := newTestZitiManager(t, srv.URL)
			zm.db = f.s.db
			f.s.zitiProvider = newZitiProviderWith(zm)
			f.s.featureManager.SetZitiManager(zm)

			if tc.recorded {
				if _, err := f.s.db.Pool.Exec(f.ctx, `
					INSERT INTO ziti_services (id, ziti_id, name, protocol, host, port, enabled, org_id)
					VALUES (gen_random_uuid(), 'held-1', $1, 'tcp', 'app.example.test', 8080, true, $2::uuid)`,
					svcName, f.org); err != nil {
					t.Fatalf("record the existing service: %v", err)
				}
			}

			code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true}`, app, app))
			if code != http.StatusBadGateway {
				t.Fatalf("status %d (%v), want 502", code, body)
			}
			if routes, _ := f.rows(app); routes != 0 {
				t.Errorf("the failed request left %d route row(s)", routes)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(deleted) != 0 {
				t.Errorf("the rollback deleted entities it did not make: %v", deleted)
			}
			if tc.recorded {
				var rows int
				if err := f.s.db.Pool.QueryRow(f.ctx,
					`SELECT COUNT(*) FROM ziti_services WHERE name=$1 AND org_id=$2::uuid`, svcName, f.org).Scan(&rows); err != nil {
					t.Fatalf("count ziti_services: %v", err)
				}
				if rows != 1 {
					t.Errorf("the existing service's row is gone")
				}
			}
		})
	}
}
