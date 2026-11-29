//go:build linux

package doctor

import (
	"context"
	"os"
	"os/exec"
)

// nmcliPaths are where NetworkManager's client is installed; it is never
// looked up on PATH.
var nmcliPaths = []string{"/usr/bin/nmcli", "/bin/nmcli"}

// Link asks the interfaces whether there is a network, and NetworkManager, if
// the system runs it, whether that network reaches the internet. NetworkManager
// answers from its own connectivity check; the agent sends nothing itself.
func (realProbes) Link(ctx context.Context) LinkState {
	if !interfacesUp() {
		return LinkState{Network: NetworkDown}
	}
	st := LinkState{Network: NetworkUp}
	for _, bin := range nmcliPaths {
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		out, err := exec.CommandContext(ctx, bin, "-t", "-f", "CONNECTIVITY", "general").Output()
		if err == nil {
			st.Internet = parseNMConnectivity(string(out))
		}
		break
	}
	return st
}
