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

// edrRunning asks pgrep for each named process by its exact name.
func edrRunning(ctx context.Context, names []string) (map[string]bool, error) {
	if _, err := os.Stat(pgrepPath); err != nil {
		return nil, errors.New("pgrep is not available")
	}
	out := map[string]bool{}
	for _, n := range names {
		// pgrep exits 0 when a process matches, 1 when none does.
		if err := exec.CommandContext(ctx, pgrepPath, "-x", n).Run(); err == nil {
			out[n] = true
		}
	}
	return out, nil
}
