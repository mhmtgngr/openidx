//go:build darwin && !ios

package ziti

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// sameUser reports why the program at the other end of a loopback connection
// is not this user's, or nil when it is. macOS has no public call for the owner
// of a connection; lsof, asked for this user's sockets only, lists the program's
// end of it when it is theirs.
func sameUser(c net.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, port, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return err
	}
	// Exit status 1 only says that something was not found; the output decides.
	out, _ := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-a", //nolint:gosec // G204: a uid and a port number
		"-u", strconv.Itoa(os.Getuid()), "-iTCP:"+port, "-Fn").Output()
	want := "n" + c.RemoteAddr().String() + "->" + c.LocalAddr().String()
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == want {
			return nil
		}
	}
	return errors.New("the connecting program is not this user's")
}
