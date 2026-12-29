package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/updater"
)

// An enrolled device that cannot learn its organization's update ring must
// say so, so that "update --apply" does not install outside it; a device that
// is not enrolled has no ring.
func TestTheUpdateRingIsReadOrTheFailureReported(t *testing.T) {
	old := configDir
	t.Cleanup(func() { configDir = old })
	answer := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(answer)
		_, _ = w.Write([]byte(`{"update":{"manifest_url":"https://box.example.com/latest.json","paused":true}}`))
	}))
	defer srv.Close()

	configDir = t.TempDir()
	if target, err := serverUpdateTarget(); target != nil || err != nil {
		t.Fatalf("not enrolled: %+v, %v", target, err)
	}
	cfg := &agent.AgentConfig{ServerURL: srv.URL, AgentID: "a1", AuthToken: "t"}
	if err := cfg.Save(configDir); err != nil {
		t.Fatal(err)
	}
	target, err := serverUpdateTarget()
	if err != nil || target == nil || !target.Paused || target.ManifestURL != "https://box.example.com/latest.json" {
		t.Fatalf("answered: %+v, %v", target, err)
	}
	answer = http.StatusInternalServerError
	if target, err := serverUpdateTarget(); err == nil {
		t.Fatalf("a failed answer read as no ring: %+v", target)
	}
}

// "update" reads the feed the organization's ring names, not the one in the
// config, and an unreadable channel does not keep it from a pinned version,
// which has a manifest of its own.
func TestUpdateReadsTheRingsFeed(t *testing.T) {
	old := configDir
	t.Cleanup(func() { configDir = old })
	var mu sync.Mutex
	var asked []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/config") {
			_, _ = w.Write([]byte(`{"update":{"target_version":"9.9.9","manifest_url":"` + srv.URL +
				`/releases/download/agent-latest/latest.json"}}`))
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if parts := strings.Split(r.URL.Path, "/"); len(parts) > 2 {
			asked = append(asked, parts[len(parts)-2])
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	configDir = t.TempDir()
	cfg := &agent.AgentConfig{ServerURL: srv.URL, AgentID: "a1", AuthToken: "t",
		UpdateManifestURL: srv.URL + "/config-feed/latest.json"}
	if err := cfg.Save(configDir); err != nil {
		t.Fatal(err)
	}
	updateCmd.SetContext(t.Context())
	for apply, want := range map[string][]string{
		"false": {"agent-latest"},
		"true":  {"agent-latest", "agent-latest", "agent-v9.9.9"},
	} {
		asked = nil
		if err := updateCmd.Flags().Set("apply", apply); err != nil {
			t.Fatal(err)
		}
		if err := updateCmd.RunE(updateCmd, nil); err == nil {
			t.Errorf("apply=%s: a feed that answers 404 is no error", apply)
		}
		if !slices.Equal(asked, want) {
			t.Errorf("apply=%s asked for %v, want %v", apply, asked, want)
		}
	}
	_ = updateCmd.Flags().Set("apply", "false")
}

// A downgrade is kept only when agent.json could be obeyed; the rest of the
// ring always applies.
func TestADowngradeNeedsAConfigNobodyElseCouldWrite(t *testing.T) {
	ring := &updater.Target{TargetVersion: "1.0.0", AllowDowngrade: true, Paused: true}
	if got := allowedTarget(ring, true); got != ring {
		t.Errorf("an obeyed config changed the ring: %+v", got)
	}
	got := allowedTarget(ring, false)
	if got.AllowDowngrade || got.TargetVersion != "1.0.0" || !got.Paused {
		t.Errorf("not obeyed: %+v", got)
	}
	if !ring.AllowDowngrade {
		t.Error("the ring itself was changed")
	}
	if allowedTarget(nil, false) != nil {
		t.Error("no ring became one")
	}
}
