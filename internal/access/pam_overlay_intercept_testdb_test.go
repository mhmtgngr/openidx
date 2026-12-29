package access

import (
	"net/http"
	"testing"
)

// An overlay entry with no intercept port has no overlay address to give the
// broker. It is refused: the real host would be dialed around the overlay.
func TestAnOverlayEntryWithNoInterceptPortIsNotLaunched(t *testing.T) {
	f := newExternalPamFixture(t)
	connect := func(id string) (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/entries/"+id+"/connect", "{}")
	}
	wired := f.entry("ic-wired", "ssh", "ziti", 22, `{"ssh_host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}`)
	if code, body := connect(wired); code != http.StatusOK {
		t.Fatalf("an overlay entry with its intercept port: %d %v", code, body)
	}
	bare := f.entry("ic-bare", "ssh", "ziti", 22, "{}")
	f.exec(`UPDATE pam_entries SET ziti_intercept_port = NULL WHERE id = $1`, bare)
	f.broker.mu.Lock()
	before := len(f.broker.conns)
	f.broker.mu.Unlock()
	code, body := connect(bare)
	if code != http.StatusServiceUnavailable || body["code"] != "ziti_intercept_unassigned" {
		t.Errorf("an overlay entry with no intercept port: %d %v", code, body)
	}
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	if len(f.broker.conns) != before {
		t.Errorf("the broker was given a connection for it: %d, had %d", len(f.broker.conns), before)
	}
}
