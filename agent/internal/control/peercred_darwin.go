package control

import "golang.org/x/sys/unix"

// solLocal is SOL_LOCAL from <sys/un.h>.
const solLocal = 0

// peerUID returns the user id of the process at the other end of a connected
// Unix socket, as the kernel recorded it when it connected.
func peerUID(fd uintptr) (uint32, error) {
	cred, err := unix.GetsockoptXucred(int(fd), solLocal, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
