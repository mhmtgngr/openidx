//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// edrRunning looks in the process table for a root-owned process with
// exactly each name.
func edrRunning(_ context.Context, names []string) (map[string]bool, error) {
	if _, err := os.Stat("/proc"); err != nil {
		return nil, err
	}
	return scanProcForEDR("/proc", names), nil
}

// runsAsRoot reads a process's own credentials (the Uid: line of
// /proc/<pid>/status: real, effective, saved, filesystem) and says whether its
// real and effective uids are both 0. Who owns the /proc directory is not
// asked: a user's process that makes itself non-dumpable shows a root-owned
// directory.
func runsAsRoot(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		return len(f) >= 2 && f[0] == "0" && f[1] == "0"
	}
	return false
}

// commLen is how much of a name the kernel keeps in /proc/<pid>/comm.
const commLen = 15

// scanProcForEDR finds which names run as a root process, matching
// /proc/<pid>/comm exactly. Anyone may start a process with a product's name;
// only root can run one as uid 0, which is what an installed daemon is.
func scanProcForEDR(root string, names []string) map[string]bool {
	want := map[string]string{}
	for _, n := range names {
		c := n
		if len(c) > commLen {
			c = c[:commLen]
		}
		want[c] = n
	}
	out := map[string]bool{}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || strings.Trim(e.Name(), "0123456789") != "" {
			continue
		}
		dir := filepath.Join(root, e.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue
		}
		name, ok := want[strings.TrimSpace(string(raw))]
		if !ok {
			continue
		}
		if runsAsRoot(dir) {
			out[name] = true
		}
	}
	return out
}
