package access

import (
	"crypto/tls"
	"testing"
)

// The scheme of the sign-in's return address follows the rule of the scheme an
// application is told (clientScheme): the connection's TLS first, the header
// only from a trusted hop.
func TestCallbackSchemeBelievesOnlyATrustedHop(t *testing.T) {
	const trusted, untrusted = "127.0.0.1:40000", "192.0.2.1:40000"
	for _, tc := range []struct {
		name, peer, header, want string
		tls                      bool
	}{
		{"a trusted edge's https", trusted, "https", "https", false},
		{"a trusted edge's list", trusted, "https, http", "https", false},
		{"a client's own https", untrusted, "https", "http", false},
		{"a trusted edge's other value", trusted, "javascript", "http", false},
		{"TLS, whatever the header says", untrusted, "http", "https", true},
		{"TLS from a trusted hop saying http", trusted, "http", "https", true},
		{"neither", trusted, "", "http", false},
	} {
		var state *tls.ConnectionState
		if tc.tls {
			state = &tls.ConnectionState{}
		}
		c := ctxWith(t, state, "X-Forwarded-Proto", tc.header)
		c.Request.RemoteAddr = tc.peer
		if got := callbackScheme(c); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
