package ziti

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDConnections = 4
	tcpRowOwnerPIDSize          = 24 // MIB_TCPROW_OWNER_PID: six DWORDs
)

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
	table, err := tcpConnections()
	if err != nil {
		return err
	}
	pid, ok := socketPID(table, client, server)
	if !ok {
		return errors.New("the connecting program was not found")
	}
	theirs, err := processUser(pid)
	if err != nil {
		return fmt.Errorf("read the user of process %d: %w", pid, err)
	}
	ours, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !theirs.Equals(ours.User.Sid) {
		return fmt.Errorf("the connecting program runs as %s", theirs)
	}
	return nil
}

// tcpConnections returns the IPv4 MIB_TCPTABLE_OWNER_PID of connected sockets.
func tcpConnections() ([]byte, error) {
	size := uint32(16 << 10)
	for range 5 { // the table can grow between two calls
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
			0, windows.AF_INET, tcpTableOwnerPIDConnections, 0)
		switch windows.Errno(r) {
		case windows.ERROR_SUCCESS:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// socketPID finds the socket from local to remote in the table and returns the
// process that owns it. Addresses are in network order, ports in network order
// in the low half of a DWORD.
func socketPID(table []byte, local, remote netip.AddrPort) (uint32, bool) {
	n := int(binary.LittleEndian.Uint32(table))
	for i := 0; i < n; i++ {
		off := 4 + i*tcpRowOwnerPIDSize
		if off+tcpRowOwnerPIDSize > len(table) {
			break
		}
		row := table[off:]
		at := func(o int) netip.AddrPort {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[o:o+4])), binary.BigEndian.Uint16(row[o+4:]))
		}
		if at(4) == local && at(12) == remote {
			return binary.LittleEndian.Uint32(row[20:]), true
		}
	}
	return 0, false
}

func processUser(pid uint32) (*windows.SID, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer func() { _ = token.Close() }()
	u, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid.Copy()
}
