//go:build !linux && !darwin && !windows

package control

import "errors"

// peerUID has no implementation here, so every connection is refused: the agent
// is not shipped for these systems.
func peerUID(uintptr) (uint32, error) {
	return 0, errors.New("the control socket cannot check its peer on this operating system")
}
