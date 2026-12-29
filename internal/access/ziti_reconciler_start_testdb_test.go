package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// A service that booted without OpenZiti and is connected from the admin
// settings gets its reconciler then, one only, however often it is connected.
func TestConnectingFromTheSettingsStartsTheReconcilerOnce(t *testing.T) {
	f := newExternalPamFixture(t)
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/authenticate"):
			_, _ = w.Write([]byte(`{"data":{"token":"t"}}`))
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"x"}}`))
		// The access-proxy identity exists and is already enrolled.
		case strings.HasSuffix(r.URL.Path, "/identities/x"):
			_, _ = w.Write([]byte(`{"data":{}}`))
		case strings.HasSuffix(r.URL.Path, "/identities"):
			_, _ = w.Write([]byte(`{"data":[{"id":"x","name":"access-proxy"}]}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	t.Cleanup(ctrl.Close)
	f.svc.config.ZitiCtrlURL = ctrl.URL
	f.svc.config.ZitiAdminUser, f.svc.config.ZitiAdminPassword = "admin", "a password"
	f.svc.config.ZitiIdentityDir = t.TempDir()
	f.svc.config.ZitiInsecureSkipVerify = true
	provider := NewZitiProvider()
	f.svc.zitiProvider = provider
	t.Cleanup(func() { provider.Swap(nil, nil) })
	fm := NewFeatureManager(f.db, zap.NewNop())
	f.svc.featureManager = fm

	// With the reconciler turned off no starter is set, and nothing is started.
	f.svc.StartZitiReconciler()
	if f.svc.reconciler() != nil || fm.reconcilerEnabled.Load() {
		t.Fatal("a reconciler was wired with none to start")
	}

	started := 0
	f.svc.SetZitiReconcilerStarter(func() *ZitiReconciler {
		started++
		return NewZitiReconciler(f.db, zap.NewNop(), provider, "")
	})
	r := f.router(f.admin, "admin", "super_admin")
	r.POST("/connect", f.svc.handleZitiConnect)
	connect := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/connect", nil))
		return w.Code
	}

	f.svc.config.ZitiCtrlURL = "https://127.0.0.1:1"
	if code := connect(); code != http.StatusBadGateway || started != 0 || f.svc.reconciler() != nil {
		t.Fatalf("a connect that fails: %d, reconcilers started %d", code, started)
	}
	f.svc.config.ZitiCtrlURL = ctrl.URL
	for i := 0; i < 2; i++ {
		if code := connect(); code != http.StatusOK {
			t.Fatalf("connect %d: %d", i, code)
		}
	}
	if started != 1 || f.svc.reconciler() == nil || !fm.reconcilerEnabled.Load() {
		t.Errorf("reconcilers started %d, wired %v, feature manager told %v; want 1, true, true",
			started, f.svc.reconciler() != nil, fm.reconcilerEnabled.Load())
	}
}
