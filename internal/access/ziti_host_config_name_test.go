package access

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
)

// configStore is the fake controller's config and service collections: unique
// names, and lookup by name, as the controller has them.
type configStore struct {
	mu       sync.Mutex
	next     int
	configs  map[string]string // id -> name
	services map[string]string // id -> name
}

func newConfigStore(stub *zitiStub) *configStore {
	s := &configStore{configs: map[string]string{}, services: map[string]string{}}
	for path, set := range map[string]map[string]string{
		"/edge/management/v1/configs":  s.configs,
		"/edge/management/v1/services": s.services,
	} {
		stub.on("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			want := strings.Trim(strings.TrimPrefix(r.URL.Query().Get("filter"), "name="), `"`)
			rows := []map[string]string{}
			for id, name := range set {
				if want == "" || name == want {
					rows = append(rows, map[string]string{"id": id, "name": name})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": rows})
		})
		stub.on("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var body struct{ Name string }
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, name := range set {
				if name == body.Name {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			s.next++
			id := "id-" + strconv.Itoa(s.next)
			set[id] = body.Name
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"id": id}})
		})
		stub.on("DELETE "+path, func(_ http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(set, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		})
	}
	return s
}

func (s *configStore) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for _, n := range s.configs {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Provisioning names a route's host.v1 config as teardown and the explain
// endpoint look for it, and teardown also removes one left under the earlier
// name. Other services' configs are not touched.
func TestARoutesHostConfigHasOneName(t *testing.T) {
	zm, stub, _, ctx, cleanup := teardownFixture(t)
	if zm == nil {
		return
	}
	defer cleanup()
	store := newConfigStore(stub)
	store.configs["other"] = "another-service-host"
	store.configs["other-old"] = "openidx-host-another-service"
	others := []string{"another-service-host", "openidx-host-another-service"}

	// The service row and the hosting that follow are not what is under test.
	_ = zm.setupZitiForRoute(ctx, teardownRoute, teardownSvc, "app.example.test", "app.example.test", 443)
	want := append([]string{teardownSvc + "-host"}, others...)
	slices.Sort(want)
	if got := store.names(); !slices.Equal(got, want) {
		t.Fatalf("configs after provisioning: %v, want %v", got, want)
	}

	// Provisioning again, with the service there, adds nothing.
	_ = zm.setupZitiForRoute(ctx, teardownRoute, teardownSvc, "app.example.test", "app.example.test", 443)
	if got := store.names(); !slices.Equal(got, want) {
		t.Errorf("configs after provisioning twice: %v, want %v", got, want)
	}

	for name, teardown := range map[string]func() error{
		"by route": func() error { return zm.TeardownZitiForRoute(ctx, teardownRoute) },
		"by name":  func() error { return zm.TeardownZitiServiceByName(ctx, teardownSvc) },
	} {
		store.configs["new"] = teardownSvc + "-host"
		store.configs["old"] = "openidx-host-" + teardownSvc
		if err := teardown(); err != nil {
			t.Fatalf("teardown %s: %v", name, err)
		}
		slices.Sort(others)
		if got := store.names(); !slices.Equal(got, others) {
			t.Errorf("configs after teardown %s: %v, want %v", name, got, others)
		}
	}
}

// A config left with no service is taken over, not left to make a service with
// no target.
func TestProvisioningTakesOverAHostConfigWithNoService(t *testing.T) {
	zm, stub, _, ctx, cleanup := teardownFixture(t)
	if zm == nil {
		return
	}
	defer cleanup()
	store := newConfigStore(stub)
	store.configs["left"] = teardownSvc + "-host"
	var attached []string
	stub.on("POST /edge/management/v1/services", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Configs []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		attached = body.Configs
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"id":"svc-new"}}`))
	})
	stub.on("PATCH /edge/management/v1/configs", func(http.ResponseWriter, *http.Request) {})

	_ = zm.setupZitiForRoute(ctx, teardownRoute, teardownSvc, "app.example.test", "app.example.test", 443)
	if !slices.Equal(attached, []string{"left"}) {
		t.Errorf("the service was created with configs %v, want the existing one", attached)
	}
}

// Another service's config can be under the name this service's had before: it
// stays while that service is there.
func TestTeardownLeavesAnotherServicesHostConfig(t *testing.T) {
	zm, stub, _, ctx, cleanup := teardownFixture(t)
	if zm == nil {
		return
	}
	defer cleanup()
	store := newConfigStore(stub)
	store.services["theirs"] = "openidx-host-corp"
	store.configs["theirs"] = "openidx-host-corp-host"
	store.configs["ours"] = "corp-host-host"
	if err := zm.TeardownZitiServiceByName(ctx, "corp-host"); err != nil {
		t.Fatal(err)
	}
	if got := store.names(); !slices.Equal(got, []string{"openidx-host-corp-host"}) {
		t.Errorf("configs after teardown: %v, want the other service's kept", got)
	}
	delete(store.services, "theirs")
	if err := zm.TeardownZitiServiceByName(ctx, "corp-host"); err != nil {
		t.Fatal(err)
	}
	if got := store.names(); len(got) != 0 {
		t.Errorf("configs with no other service: %v, want none", got)
	}
}

// A reconcile pass knows a host config attached under the earlier name: it is
// replaced on the service, and taken off when the target is refused.
func TestReconcileReplacesAHostConfigUnderItsEarlierName(t *testing.T) {
	pinPublishGuard(t, newFakeDNS(nil), &fakeNet{})
	for target, want := range map[string][]string{
		"http://10.0.0.5:8080":  {"new"},
		"http://127.0.0.1:8080": {},
	} {
		attached := []string{"old"}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const services, configs = "/edge/management/v1/services", "/edge/management/v1/configs"
			switch {
			case r.Method == http.MethodGet && r.URL.Path == services:
				_, _ = w.Write([]byte(`{"data":[{"id":"svc-1","name":"app-zt","roleAttributes":["app-zt"]}]}`))
			case r.Method == http.MethodGet && r.URL.Path == services+"/svc-1":
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"configs": attached, "roleAttributes": []string{"app-zt"}}})
			case r.Method == http.MethodPatch && r.URL.Path == services+"/svc-1":
				var body struct{ Configs []string }
				_ = json.NewDecoder(r.Body).Decode(&body)
				if len(body.Configs) > 1 {
					w.WriteHeader(http.StatusBadRequest) // one config of a type
					return
				}
				attached = body.Configs
			case r.Method == http.MethodGet && r.URL.Path == configs:
				_, _ = w.Write([]byte(`{"data":[{"id":"old","name":"openidx-host-app-zt"}]}`))
			case r.Method == http.MethodPost && r.URL.Path == configs:
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"data":{"id":"new"}}`))
			default:
				_, _ = w.Write([]byte(`{"data":{}}`))
			}
		}))
		rec := &ZitiReconciler{logger: zap.NewNop(), status: map[string]string{}}
		err := rec.ensureService(t.Context(), newTestZitiManager(t, srv.URL),
			DesiredRoute{ServiceName: "app-zt", ToURL: target, HostingMode: HostingModeDirect})
		srv.Close()
		if refused := len(want) == 0; (err != nil) != refused {
			t.Errorf("%s: %v", target, err)
		}
		if !slices.Equal(attached, want) {
			t.Errorf("%s: the service has configs %v, want %v", target, attached, want)
		}
	}
}

// The explain endpoint finds the host config under either name, and reports it
// missing when there is neither.
func TestExplainFindsTheHostConfig(t *testing.T) {
	zm, stub, db, ctx, cleanup := teardownFixture(t)
	if zm == nil {
		return
	}
	defer cleanup()
	store := newConfigStore(stub)
	svc := &Service{db: db, logger: zap.NewNop()}
	provider := NewZitiProvider()
	provider.Swap(zm, func() {})
	svc.SetZitiProvider(provider)

	for config, want := range map[string]string{
		teardownSvc + "-host":          "ok",
		"openidx-host-" + teardownSvc:  "ok",
		"another-service-host":         "missing",
		"openidx-host-another-service": "missing",
	} {
		clear(store.configs)
		store.configs["c"] = config
		store.services["s"] = teardownSvc
		got := ""
		for _, hop := range svc.explainService(ctx, teardownSvc).Chain {
			if hop.Step == 3 {
				got = hop.Status
			}
		}
		if got != want {
			t.Errorf("with config %s the host hop is %q, want %q", config, got, want)
		}
	}
}
