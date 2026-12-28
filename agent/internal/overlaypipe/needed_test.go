package overlaypipe

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOnlyAnUnreadableKeyNeedsTheService(t *testing.T) {
	key := filepath.Join(t.TempDir(), "ziti-identity.json")
	if Needed(key) {
		t.Error("a missing key is not one that belongs to another account")
	}
	if err := os.WriteFile(key, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if Needed(key) {
		t.Error("a key we can read needs nobody")
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // neither the mode bits nor root's rights can refuse us here
	}
	if err := os.Chmod(key, 0); err != nil {
		t.Fatal(err)
	}
	if !Needed(key) {
		t.Error("a key we may not read needs the service")
	}
}
