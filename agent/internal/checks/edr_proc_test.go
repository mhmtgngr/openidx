//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"testing"
)

// On Linux a product counts as running only when a process with exactly its
// name (as the kernel records it, at most 15 characters) runs with real and
// effective uid 0, read from the process's own credentials. Anyone can start a
// process called "falcon-sensor", and a user's process can make its /proc
// directory look root-owned; only root can hold uid 0.
func TestEDRProcessesMustMatchExactlyAndRunAsRoot(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, comm, uidLine string) {
		dir := filepath.Join(root, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		status := "Name:\t" + comm + "\nState:\tS (sleeping)\n" + uidLine + "\nGid:\t0\t0\t0\t0\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc("10", "falcon-sensor", "Uid:\t0\t0\t0\t0")
	proc("11", "wdavdaemon", "Uid:\t1000\t1000\t1000\t1000") // a user's process with the product's name
	proc("12", "my-s1-agent-fake", "Uid:\t0\t0\t0\t0")       // contains the name, is not it
	proc("13", "elastic-endpoin", "Uid:\t0\t0\t0\t0")        // the kernel cuts names at 15 characters
	proc("14", "s1-agent", "Uid:\t1000\t0\t0\t0")            // effective root, real user: not a daemon
	proc("15", "sentineld", "")                              // no credentials readable
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := scanProcForEDR(root, []string{"falcon-sensor", "wdavdaemon", "s1-agent", "elastic-endpoint", "sentineld"})
	if len(got) != 2 || !got["falcon-sensor"] || !got["elastic-endpoint"] {
		t.Errorf("running = %v, want falcon-sensor and elastic-endpoint", got)
	}
}
