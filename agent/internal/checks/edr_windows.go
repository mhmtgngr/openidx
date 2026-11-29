//go:build windows

package checks

import (
	"context"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// edrRunning asks the service control manager which of the named services is
// running. A service that does not exist is simply not running.
func edrRunning(_ context.Context, names []string) (map[string]bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	out := map[string]bool{}
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		st, err := s.Query()
		s.Close()
		if err == nil && st.State == svc.Running {
			out[n] = true
		}
	}
	return out, nil
}
