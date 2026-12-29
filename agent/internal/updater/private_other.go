//go:build !windows

package updater

import (
	"errors"
	"os"
	"syscall"
)

// makePrivate sets dir to 0700. A symbolic link, or a directory another
// account owns, is refused: its owner can replace what is in it whatever its
// mode, between the last digest check and the install.
func makePrivate(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("it is not a directory")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("another account owns it")
	}
	return os.Chmod(dir, 0o700)
}
