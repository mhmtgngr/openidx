//go:build windows

package ziti

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestTheBridgeServesItsOwnUserOnWindows runs the shared case where the Windows
// step looks for it.
func TestTheBridgeServesItsOwnUserOnWindows(t *testing.T) { theBridgeServesItsOwnUser(t) }

func TestTheProcessIsTheClientsNotTheListeners(t *testing.T) {
	row := func(localPort, remotePort uint16, pid uint32) []byte {
		b := make([]byte, tcpRowOwnerPIDSize)
		copy(b[4:], []byte{127, 0, 0, 1})
		binary.BigEndian.PutUint16(b[8:], localPort)
		copy(b[12:], []byte{127, 0, 0, 1})
		binary.BigEndian.PutUint16(b[16:], remotePort)
		binary.LittleEndian.PutUint32(b[20:], pid)
		return b
	}
	table := binary.LittleEndian.AppendUint32(nil, 2)
	table = append(table, row(8080, 50000, 1)...)
	table = append(table, row(50000, 8080, 2)...)
	client, server := netip.MustParseAddrPort("127.0.0.1:50000"), netip.MustParseAddrPort("127.0.0.1:8080")
	if pid, ok := socketPID(table, client, server); !ok || pid != 2 {
		t.Fatalf("socketPID = %d, %v; want 2", pid, ok)
	}
	if _, ok := socketPID(table, netip.MustParseAddrPort("127.0.0.1:50001"), server); ok {
		t.Fatal("an unknown connection has a process")
	}
}
