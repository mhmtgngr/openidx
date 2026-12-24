package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// What the access service writes for a router to dial is an address it judged,
// never a name the router would resolve for itself.
func TestARouterHostedRouteIsEmittedAsACheckedAddressOrNotAtAll(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"app.corp.example":   "10.0.0.5",
		"moved.corp.example": "127.0.0.1",
		"db.corp.example":    "10.0.0.20",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")

	run := func(d DesiredRoute, recs ...*ZitiReconciler) (written []string, detached bool, err error) {
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/edge/management/v1/services":
				_, _ = w.Write([]byte(`{"data":[{"id":"svc-1","name":"app-zt","roleAttributes":["app-zt"]}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/edge/management/v1/services/svc-1":
				_, _ = w.Write([]byte(`{"data":{"configs":["cfg-old"]}}`))
			case r.Method == http.MethodPatch && r.URL.Path == "/edge/management/v1/services/svc-1":
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), `"configs":[]`) {
					detached = true
				}
			case r.Method == http.MethodGet && r.URL.Path == "/edge/management/v1/configs":
				if strings.Contains(r.URL.RawQuery, "app-zt-host") && err == nil && strings.Contains(d.ServiceName, "app") {
					_, _ = w.Write([]byte(`{"data":[{"id":"cfg-old","name":"app-zt-host","data":{"address":"old.corp.example","port":80,"protocol":"tcp"}}]}`))
					return
				}
				_, _ = w.Write([]byte(`{"data":[]}`))
			case strings.HasPrefix(r.URL.Path, "/edge/management/v1/configs"):
				var body struct {
					Data struct {
						Address string `json:"address"`
					} `json:"data"`
				}
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &body)
				written = append(written, body.Data.Address)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":{"id":"cfg-old"}}`))
			default:
				_, _ = w.Write([]byte(`{"data":{}}`))
			}
		}))
		defer srv.Close()
		zm := &ZitiManager{logger: zap.NewNop(), mgmtToken: "fake", mgmtClient: srv.Client(),
			cfg: &config.Config{ZitiCtrlURL: srv.URL}, initialized: true}
		rec := &ZitiReconciler{logger: zap.NewNop(), status: map[string]string{}}
		if len(recs) > 0 {
			rec = recs[0]
		}
		e := rec.ensureService(context.Background(), zm, d)
		mu.Lock()
		defer mu.Unlock()
		return written, detached, e
	}
	route := func(to, pin string) DesiredRoute {
		return DesiredRoute{ServiceName: "app-zt", ToURL: to, TargetPin: pin, HostingMode: HostingModeDirect}
	}

	for name, d := range map[string]DesiredRoute{
		"a name is written as its address": route("http://app.corp.example:8080", ""),
		"a pin wins over what the name says now": route("http://moved.corp.example:8080",
			"moved.corp.example 10.0.0.5"),
		"a pin of another host does not apply": route("http://app.corp.example:8080", "other.corp.example 10.0.0.9"),
	} {
		written, detached, err := run(d)
		if err != nil || detached || len(written) != 1 || written[0] != "10.0.0.5" {
			t.Errorf("%s: written %v detached %v err %v, want 10.0.0.5", name, written, detached, err)
		}
	}
	for name, d := range map[string]DesiredRoute{
		"loopback":                  route("http://127.0.0.1:8080", ""),
		"a name of the database":    route("http://db.corp.example:5432", ""),
		"a pin that is now refused": route("http://app.corp.example", "app.corp.example 10.0.0.20"),
	} {
		written, detached, err := run(d)
		if err == nil || !strings.HasPrefix(err.Error(), "target refused") {
			t.Errorf("%s: err %v, want target refused", name, err)
			continue
		}
		if len(written) != 0 || !detached {
			t.Errorf("%s: written %v detached %v, want nothing written and the old config detached", name, written, detached)
		}
		if name == "a pin that is now refused" && strings.Contains(err.Error(), "10.0.0.20") {
			t.Errorf("%s: the status tells where the name resolved: %v", name, err)
		}
	}

	// A name that cannot be looked up has not been refused: what is there stays,
	// nothing is written, and only a lasting failure detaches it.
	prevNow := guardNow
	t.Cleanup(func() { guardNow = prevNow })
	start := time.Now()
	guardNow = func() time.Time { return start }
	rec := &ZitiReconciler{logger: zap.NewNop(), status: map[string]string{}}
	gone := route("http://gone.corp.example", "")
	written, detached, err := run(gone, rec)
	if err == nil || len(written) != 0 || detached {
		t.Errorf("a first failed lookup: written %v detached %v err %v, want an error and nothing changed", written, detached, err)
	}
	guardNow = func() time.Time { return start.Add(denylistMaxAge + time.Second) }
	written, detached, err = run(gone, rec)
	if err == nil || len(written) != 0 || !detached {
		t.Errorf("a lasting failed lookup: written %v detached %v err %v, want the old config detached", written, detached, err)
	}
	// A lookup that succeeds starts the count again.
	dns.set("gone.corp.example", "10.0.0.7")
	if _, _, err = run(gone, rec); err != nil {
		t.Fatalf("after the name came back: %v", err)
	}
	dns.fail("gone.corp.example")
	if _, detached, err = run(gone, rec); err == nil || detached {
		t.Errorf("the first failure after a success: detached %v err %v, want the config kept", detached, err)
	}
}
