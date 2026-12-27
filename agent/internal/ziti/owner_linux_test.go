//go:build linux && !android

package ziti

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const procTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12 1
   2: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1001        0 13 1
`

// TestTheOwnerIsTheClientsNotTheListeners: both ends of a loopback connection
// are in the table, and only the client's says who connected.
func TestTheOwnerIsTheClientsNotTheListeners(t *testing.T) {
	client, server := netip.MustParseAddrPort("127.0.0.1:50000"), netip.MustParseAddrPort("127.0.0.1:8080")
	uid, err := socketUID(strings.NewReader(procTable), client, server)
	if err != nil || uid != 1001 {
		t.Fatalf("socketUID = %d, %v; want 1001", uid, err)
	}
	other := netip.MustParseAddrPort("127.0.0.1:50001")
	if _, err := socketUID(strings.NewReader(procTable), other, server); !errors.Is(err, errNoOwner) {
		t.Fatalf("an unknown connection has an owner: %v", err)
	}
}

func TestAMappedAddressIsTheIPv4One(t *testing.T) {
	got, ok := procAddr("0000000000000000FFFF00000100007F:1F90")
	if !ok || got != netip.MustParseAddrPort("127.0.0.1:8080") {
		t.Fatalf("procAddr = %v, %v", got, ok)
	}
}
