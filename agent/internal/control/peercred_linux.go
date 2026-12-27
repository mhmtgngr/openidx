package control

import "golang.org/x/sys/unix"

// peerUID returns the user id of the process at the other end of a connected
// Unix socket, as the kernel recorded it when it connected.
func peerUID(fd uintptr) (uint32, error) {
	cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
