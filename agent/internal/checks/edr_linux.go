//go:build linux

package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// edrRunning looks in the process table for a root-owned process with
// exactly each name.
func edrRunning(_ context.Context, names []string) (map[string]bool, error) {
	if _, err := os.Stat("/proc"); err != nil {
		return nil, err
	}
	return scanProcForEDR("/proc", names, procOwner), nil
}

// procOwner is the uid that owns a /proc/<pid> directory: the process's.
func procOwner(path string) (uint32, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// commLen is how much of a name the kernel keeps in /proc/<pid>/comm.
const commLen = 15

// scanProcForEDR finds which names run as a process owned by root, matching
// /proc/<pid>/comm exactly. Anyone may start a process with a product's name;
// only root can own one, which is what an installed product's daemon is.
func scanProcForEDR(root string, names []string, owner func(string) (uint32, bool)) map[string]bool {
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
		if uid, ok := owner(dir); ok && uid == 0 {
			out[name] = true
		}
	}
	return out
}
