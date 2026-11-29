//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"testing"
)

// On Linux a product counts as running only when a process with exactly its
// name (as the kernel records it, at most 15 characters) runs as root. Anyone
// can start a process called "falcon-sensor"; only root can start one owned by
// root, and a name that merely contains the product's does not count.
func TestEDRProcessesMustMatchExactlyAndRunAsRoot(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, comm string, uid uint32) {
		dir := filepath.Join(root, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		uids[dir] = uid
	}
	uids = map[string]uint32{}
	owner := func(path string) (uint32, bool) { u, ok := uids[path]; return u, ok }

	proc("10", "falcon-sensor", 0)
	proc("11", "wdavdaemon", 1000)    // a user's process with the product's name
	proc("12", "my-s1-agent-fake", 0) // contains the name, is not it
	proc("13", "elastic-endpoin", 0)  // the kernel cuts names at 15 characters
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := scanProcForEDR(root, []string{"falcon-sensor", "wdavdaemon", "s1-agent", "elastic-endpoint"}, owner)
	want := map[string]bool{"falcon-sensor": true, "elastic-endpoint": true}
	if len(got) != len(want) || !got["falcon-sensor"] || !got["elastic-endpoint"] {
		t.Errorf("running = %v, want %v", got, want)
	}
}

var uids map[string]uint32
