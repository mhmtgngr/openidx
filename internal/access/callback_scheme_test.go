package access

import (
	"context"
	"crypto/tls"
	"testing"
)

// On a host a route serves, the sign-in's return address takes its scheme from
// the route's from_url, which is what the address was registered from. No
// header is read, so an edge that ends TLS needs no trust setting and a client
// cannot choose the scheme.
func TestCallbackSchemeOnAnApplicationHostIsTheRoutes(t *testing.T) {
	const trusted, untrusted = "127.0.0.1:40000", "192.0.2.1:40000"
	for _, tc := range []struct {
		name, from, peer, header, want string
		tls                            bool
	}{
		{"https route, a client's http", "https://app.example.com", untrusted, "http", "https", false},
		{"https route, a client's javascript", "https://app.example.com", untrusted, "javascript", "https", false},
		{"https route, no header", "https://app.example.com", untrusted, "", "https", false},
		{"https route, a trusted hop's http", "https://app.example.com", trusted, "http", "https", false},
		{"https route in capitals", "HTTPS://app.example.com", untrusted, "http", "https", false},
		{"http route", "http://app.example.com", untrusted, "https", "http", false},
		{"http route over TLS", "http://app.example.com", trusted, "https", "http", true},
		{"a from_url with no scheme", "app.example.com", untrusted, "http", "https", false},
	} {
		var state *tls.ConnectionState
		if tc.tls {
			state = &tls.ConnectionState{}
		}
		c := ctxWith(t, state, "X-Forwarded-Proto", tc.header)
		c.Request.RemoteAddr = tc.peer
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(),
			applicationRouteKey{}, &ProxyRoute{FromURL: tc.from}))
		if got := (&Service{}).callbackScheme(c); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// On a host no route serves (OpenIDX's own, where path routes sign in), TLS
// wins, then the first value of X-Forwarded-Proto when it is http or https,
// from any hop: both addresses have to be registered to be of any use. Any
// other value is ignored.
func TestCallbackSchemeElsewhereIsTLSOrADeclaredHTTPOrHTTPS(t *testing.T) {
	const trusted, untrusted = "127.0.0.1:40000", "192.0.2.1:40000"
	for _, tc := range []struct {
		name, peer, header, want string
		tls                      bool
	}{
		{"an untrusted edge's https", untrusted, "https", "https", false},
		{"an untrusted edge's HTTPS", untrusted, "HTTPS", "https", false},
		{"a trusted edge's list", trusted, "https, http", "https", false},
		{"a list that starts with http", untrusted, "http, https", "http", false},
		{"http", untrusted, "http", "http", false},
		{"javascript", trusted, "javascript", "http", false},
		{"empty", trusted, "", "http", false},
		{"TLS, whatever the header says", untrusted, "http", "https", true},
		{"TLS and javascript", trusted, "javascript", "https", true},
	} {
		var state *tls.ConnectionState
		if tc.tls {
			state = &tls.ConnectionState{}
		}
		c := ctxWith(t, state, "X-Forwarded-Proto", tc.header)
		c.Request.RemoteAddr = tc.peer
		if got := (&Service{}).callbackScheme(c); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
