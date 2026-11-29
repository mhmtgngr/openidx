//go:build linux

package checks

import "context"

// edrRunning looks for the named processes in the process table.
func edrRunning(_ context.Context, names []string) (map[string]bool, error) {
	running, err := listRunningProcesses()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range names {
		if isRunning(running, n) {
			out[n] = true
		}
	}
	return out, nil
}
