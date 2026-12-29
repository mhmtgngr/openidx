//go:build !windows

package agent

import (
	"fmt"
	"os"
	"syscall"

	"github.com/openidx/openidx/agent/internal/plugin"
)

const defaultUpdatePublisherFile = "/etc/openidx-agent/update-publisher.pem"

// ownedByUs refuses a path that an account other than root and this process's
// own could change.
func ownedByUs(path string) error { return ownedBy(path, os.Geteuid()) }

func ownedBy(path string, euid int) error {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of %s", path)
	}
	if uid := int(st.Uid); uid != 0 && uid != euid {
		return fmt.Errorf("%s belongs to another account (uid %d)", path, uid)
	}
	return plugin.CheckTrustedPath(path)
}
