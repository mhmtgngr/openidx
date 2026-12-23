package access

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Enabling BrowZer on a service answers success only when its route exists.
// The route insert used to be logged and then answered 200, and by then the
// old route had been deleted and the controller's role attributes changed.
// These tests pin the refusal: the error is answered, and the controller's
// role attributes are put back in the same request.

// patchRecorder records the body of every role-attribute PATCH the controller
// receives, in order, so a test can read what was sent last.
type patchRecorder struct {
	mu     sync.Mutex
	bodies []string
}

func (p *patchRecorder) record(stub *zitiStub) {
	stub.on("PATCH /edge/management/v1/services", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.bodies = append(p.bodies, string(b))
		p.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

func (p *patchRecorder) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.bodies...)
}

// plainService makes the controller report a service that does not carry
// browzer-enabled yet, so enabling it has something to patch and undo.
func plainService(stub *zitiStub) *patchRecorder {
	stub.ok("GET /edge/management/v1/services/"+browzerZitiID,
		`{"data":{"id":"`+browzerZitiID+`","name":"`+browzerName+`","roleAttributes":["other-attr"]}}`)
	rec := &patchRecorder{}
	rec.record(stub)
	return rec
}

// The allowed case: the route is replaced, the service carries browzer-enabled
// after one patch, and nothing is undone.
func TestEnablingBrowZerOnAServiceWithAPathPatchesTheAttributeOnceAndAnswersSuccess(t *testing.T) {
	s, stub, db, ctx, cleanup := browzerFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	rec := plainService(stub)

	w := call(t, s, ctx, http.MethodPost, browzerZitiID,
		map[string]any{"path": "/app"}, s.handleEnableBrowZerOnService)
	if w.Code != http.StatusOK {
		t.Fatalf("enabling BrowZer with a path answered %d: %s", w.Code, w.Body.String())
	}
	patches := rec.all()
	if len(patches) != 1 || !strings.Contains(patches[0], "browzer-enabled") {
		t.Fatalf("controller patches = %q; want one patch adding browzer-enabled", patches)
	}
	if n := browzerRoutes(t, db, ctx); n != 1 {
		t.Errorf("%d BrowZer routes after a successful enable; want 1", n)
	}
}

// Refused: the path route cannot be inserted. The handler answers an error,
// the old route is still there (the delete rolled back with the insert), and
// the controller's role attributes are restored to what they were.
func TestABrowZerEnableWhosePathRouteCannotBeInsertedAnswersAnErrorAndUndoesItsChanges(t *testing.T) {
	s, stub, db, ctx, cleanup := browzerFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	rec := plainService(stub)
	refuseWrites(t, db, ctx, "proxy_routes", "INSERT")

	w := call(t, s, ctx, http.MethodPost, browzerZitiID,
		map[string]any{"path": "/app"}, s.handleEnableBrowZerOnService)
	if w.Code == http.StatusOK {
		t.Fatalf("the path route could not be created and the handler answered 200: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "could not be created") {
		t.Errorf("the response does not say the route was not created: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "browzer_path") {
		t.Errorf("a failed enable names a browzer_path in its body: %s", w.Body.String())
	}

	patches := rec.all()
	if len(patches) != 2 {
		t.Fatalf("controller patches = %q; want the enable and then its undo", patches)
	}
	if strings.Contains(patches[1], "browzer-enabled") || !strings.Contains(patches[1], "other-attr") {
		t.Errorf("the undo patch sent %s; want the original attributes without browzer-enabled", patches[1])
	}
	var fromURL string
	if err := db.Pool.QueryRow(ctx,
		`SELECT from_url FROM proxy_routes WHERE ziti_service_name = $1 AND browzer_enabled = true`,
		browzerName).Scan(&fromURL); err != nil {
		t.Fatalf("the service's existing BrowZer route is gone after a failed enable: %v", err)
	}
	if !strings.HasSuffix(fromURL, "/old") {
		t.Errorf("the surviving route is %q; want the one that was there before the request", fromURL)
	}
}

// Refused: the vhost route cannot be inserted, with the same answer and undo.
func TestABrowZerEnableWhoseVhostRouteCannotBeInsertedAnswersAnErrorAndUndoesItsChanges(t *testing.T) {
	s, stub, db, ctx, cleanup := browzerFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	rec := plainService(stub)
	refuseWrites(t, db, ctx, "proxy_routes", "INSERT")

	w := call(t, s, ctx, http.MethodPost, browzerZitiID,
		map[string]any{"domain": "app.example.test"}, s.handleEnableBrowZerOnService)
	if w.Code == http.StatusOK {
		t.Fatalf("the vhost route could not be created and the handler answered 200: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "could not be created") {
		t.Errorf("the response does not say the vhost route was not created: %s", w.Body.String())
	}
	patches := rec.all()
	if len(patches) != 2 || strings.Contains(patches[1], "browzer-enabled") {
		t.Errorf("controller patches = %q; want the enable and then an undo without browzer-enabled", patches)
	}
}
