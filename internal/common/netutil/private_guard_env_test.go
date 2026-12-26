package netutil

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The guard reads OIDX_OUTBOUND_ALLOWLIST once, so a child process asks it.
func TestPrivateNetworkGuardReadsTheAllowlist(t *testing.T) {
	const child = "OIDX_TEST_GUARD_URL"
	if url := os.Getenv(child); url != "" {
		resp, err := PrivateNetworkGuard().Client(5 * time.Second).Get(url)
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		if errors.Is(err, ErrDestinationNotAllowed) {
			t.Fatal("refused")
		}
		t.Fatalf("unexpected: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	for list, reaches := range map[string]bool{"": false, "localhost": true} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPrivateNetworkGuardReadsTheAllowlist$")
		cmd.Env = append(os.Environ(), child+"="+url, "OIDX_OUTBOUND_ALLOWLIST="+list)
		out, err := cmd.CombinedOutput()
		if (err == nil) != reaches || (!reaches && !strings.Contains(string(out), "refused")) {
			t.Errorf("allowlist %q: err=%v\n%s", list, err, out)
		}
	}
}
