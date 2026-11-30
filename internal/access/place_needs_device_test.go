package access

import (
	"testing"

	"github.com/openidx/openidx/internal/connectassist"
)

// A place opened in the browser needs the person's device when its address is
// only reachable inside the network: the tunnel carries it. A public address
// does not, and a brokered session never does unless the device gate enforces.
func TestPlaceNeedsDevice(t *testing.T) {
	s := &Service{}
	for _, tc := range []struct {
		name string
		node connectassist.Node
		want bool
	}{
		{"dark app through the agent", connectassist.Node{ID: "app:1", Reach: reachAgent}, true},
		{"brokered rdp", connectassist.Node{ID: "pam:1", Reach: reachBroker}, false},
		{"public link", connectassist.Node{ID: "link:1", Reach: "url", URL: "https://wiki.example.org/x"}, false},
		{"link to a private address", connectassist.Node{ID: "link:2", Reach: "url", URL: "http://192.0.2.10/x", Host: "198.51.100.1"}, false},
		{"link to an rfc1918 address", connectassist.Node{ID: "link:3", Reach: "url", URL: "https://10.1.2.3:8443/"}, true}, // topology-ok: a generic RFC1918 example
		{"link to a single-label name", connectassist.Node{ID: "link:4", Reach: "url", URL: "http://intranet/"}, true},
		{"link to an internal suffix", connectassist.Node{ID: "link:5", Reach: "url", URL: "https://prtg.corp.internal/"}, true},
		{"website entry on a .local host", connectassist.Node{ID: "pam:2", Reach: "url", URL: "https://nas.local"}, true},
		{"website entry on a public host", connectassist.Node{ID: "pam:3", Reach: "url", URL: "https://portal.example.com"}, false},
		{"link with no url", connectassist.Node{ID: "link:6", Reach: "url"}, false},
	} {
		if got := s.placeNeedsDevice(tc.node, false); got != tc.want {
			t.Errorf("%s: placeNeedsDevice = %v, want %v", tc.name, got, tc.want)
		}
	}
}
