//go:build linux && !android

package ziti

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

var errNoOwner = errors.New("the connecting program was not found")

// sameUser reports why the program at the other end of a loopback connection
// is not this user's, or nil when it is.
func sameUser(c net.Conn) error {
	client, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return err
	}
	server, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return err
	}
	// A dual-stack program's connection to 127.0.0.1 is in the IPv6 table.
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(table)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		uid, err := socketUID(f, client, server)
		_ = f.Close()
		if errors.Is(err, errNoOwner) {
			continue
		}
		if err != nil {
			return err
		}
		if uid != os.Getuid() {
			return fmt.Errorf("the connecting program runs as user %d", uid)
		}
		return nil
	}
	return errNoOwner
}

// socketUID finds the socket from local to remote in a /proc/net/tcp table and
// returns the user that owns it.
func socketUID(table io.Reader, local, remote netip.AddrPort) (int, error) {
	sc := bufio.NewScanner(table)
	for sc.Scan() {
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid ...
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		l, okL := procAddr(f[1])
		r, okR := procAddr(f[2])
		if okL && okR && l == local && r == remote {
			return strconv.Atoi(f[7])
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errNoOwner
}

// procAddr reads "0100007F:1F90": the address as 32-bit words in the machine's
// byte order, the port in plain hexadecimal.
func procAddr(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(host)
	if err != nil || len(b)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	addr, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), true
}
