package middleware

import (
	"testing"

	"github.com/gin-gonic/gin"
)

// TrustedPeer answers the question the service asks before it believes a
// forwarded header: is the hop that sent this request one of the proxies
// ConfigureTrustedProxies trusts? The table runs each configuration through the
// same entry point the services use.
func TestTrustedPeerFollowsTheConfiguredProxies(t *testing.T) {
	t.Cleanup(func() {
		t.Setenv("OIDX_TRUSTED_PROXIES", "")
		ConfigureTrustedProxies(gin.New(), nil)
	})

	cases := []struct {
		name string
		env  string
		peer string
		want bool
	}{
		{"loopback is trusted by default", "", "127.0.0.1:5555", true},
		{"IPv6 loopback is trusted by default", "", "[::1]:5555", true},
		{"an unknown hop is not trusted by default", "", "203.0.113.7:5555", false},
		{"a hop listed in the environment is trusted", "198.51.100.0/24", "198.51.100.9:5555", true},
		{"loopback is replaced when the environment names hops", "198.51.100.0/24", "127.0.0.1:5555", false},
		{"an unlisted hop stays untrusted", "198.51.100.0/24", "203.0.113.7:5555", false},
		{"the wildcard trusts every hop", "*", "203.0.113.7:5555", true},
		{"a peer without a port is read as an address", "198.51.100.0/24", "198.51.100.9", true},
		{"an address that does not parse is untrusted", "", "not-an-address", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OIDX_TRUSTED_PROXIES", tc.env)
			ConfigureTrustedProxies(gin.New(), nil)
			if got := TrustedPeer(tc.peer); got != tc.want {
				t.Fatalf("TrustedPeer(%q) with OIDX_TRUSTED_PROXIES=%q = %v, want %v", tc.peer, tc.env, got, tc.want)
			}
		})
	}
}
