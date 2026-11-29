//go:build !linux && !windows

package checks

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

// pgrepPath is the system's pgrep; it is never looked up on PATH.
const pgrepPath = "/usr/bin/pgrep"

// edrRunning asks pgrep for each named process by its exact name, run by root.
func edrRunning(ctx context.Context, names []string) (map[string]bool, error) {
	if _, err := os.Stat(pgrepPath); err != nil {
		return nil, errors.New("pgrep is not available")
	}
	out := map[string]bool{}
	for _, n := range names {
		// pgrep exits 0 when a process matches, 1 when none does.
		// Exactly this name, owned by root (what an installed daemon is; anyone
		// can start a process with the same name), and "--" so a name can never
		// be read as an option.
		if err := exec.CommandContext(ctx, pgrepPath, "-x", "-U", "root", "--", n).Run(); err == nil {
			out[n] = true
		}
	}
	return out, nil
}
