package middleware

import (
	"net/http"
	"testing"
)

// TestMatchesDomain locks in the exact/subdomain matching and, importantly, the
// look-alike rejections that a CSRF origin check depends on.
func TestMatchesDomain(t *testing.T) {
	cases := []struct {
		host, domain string
		want         bool
	}{
		{"example.com", "example.com", true},           // exact
		{"app.example.com", "example.com", true},       // subdomain
		{"a.b.example.com", "example.com", true},       // nested subdomain
		{"EXAMPLE.com", "example.COM", true},           // case-insensitive
		{"notexample.com", "example.com", false},       // suffix without dot boundary
		{"example.com.evil.com", "example.com", false}, // classic prefix trick
		{"evil.com", "example.com", false},             // unrelated
		{"", "example.com", false},                     // empty host
	}
	for _, tc := range cases {
		if got := matchesDomain(tc.host, tc.domain); got != tc.want {
			t.Errorf("matchesDomain(%q,%q)=%v want %v", tc.host, tc.domain, got, tc.want)
		}
	}
}

// TestRequestHost: the host a request was addressed to, without port, brackets
// or trailing dot, in lower case.
func TestRequestHost(t *testing.T) {
	cases := []struct {
		hostport, want string
	}{
		{"a.example.com:443", "a.example.com"},
		{"[::1]:80", "::1"},
		{"[::1]", "::1"},
		{"A.Example.com.", "a.example.com"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := requestHost(tc.hostport); got != tc.want {
			t.Errorf("requestHost(%q)=%q want %q", tc.hostport, got, tc.want)
		}
	}
}

func TestIsAllowedOrigin(t *testing.T) {
	cases := []struct {
		origin, ownHost, trusted string
		want                     bool
	}{
		{"https://evil.com", "", "", false},                                         // nothing configured → refused
		{"https://app.example.com", "app.example.com", "", true},                    // own host
		{"https://app.example.com:8443", "app.example.com", "", true},               // own host, port dropped at the edge
		{"https://evil.example.com", "app.example.com", "", false},                  // sibling
		{"https://example.com", "app.example.com", "", false},                       // parent
		{"null", "app.example.com", "", false},                                      // opaque origin names no host
		{"https://app.example.com", "", "", false},                                  // no own host to match
		{"https://app.example.com", "other.example.com", "example.com", true},       // matching subdomain via trusted domain
		{"https://example.com:8443", "other.example.com", "example.com", true},      // port ignored (Hostname())
		{"https://evil.com", "other.example.com", "example.com", false},             // cross-origin
		{"https://example.com.evil.com", "other.example.com", "example.com", false}, // look-alike
		{"://malformed", "app.example.com", "example.com", false},                   // unparseable → blocked
	}
	for _, tc := range cases {
		if got := isAllowedOrigin(tc.origin, tc.ownHost, tc.trusted); got != tc.want {
			t.Errorf("isAllowedOrigin(%q,%q,%q)=%v want %v", tc.origin, tc.ownHost, tc.trusted, got, tc.want)
		}
	}
}

func TestIsAllowedReferer(t *testing.T) {
	cases := []struct {
		referer, ownHost, trusted string
		want                      bool
	}{
		{"https://evil.com/x", "", "", false},
		{"https://app.example.com/login", "app.example.com", "", true},
		{"https://evil.example.com/x", "app.example.com", "", false},
		{"https://app.example.com/login", "other.example.com", "example.com", true},
		{"https://evil.com/x", "other.example.com", "example.com", false},
		{"https://example.com.evil.com/x", "other.example.com", "example.com", false},
	}
	for _, tc := range cases {
		if got := isAllowedReferer(tc.referer, tc.ownHost, tc.trusted); got != tc.want {
			t.Errorf("isAllowedReferer(%q,%q,%q)=%v want %v", tc.referer, tc.ownHost, tc.trusted, got, tc.want)
		}
	}
}

func TestSameSiteFromString(t *testing.T) {
	cases := map[string]http.SameSite{
		"none":    http.SameSiteNoneMode,
		"lax":     http.SameSiteLaxMode,
		"strict":  http.SameSiteStrictMode,
		"STRICT":  http.SameSiteStrictMode, // case-insensitive
		"default": http.SameSiteDefaultMode,
		"":        http.SameSiteDefaultMode,
		"garbage": http.SameSiteDefaultMode, // unknown → default
	}
	for in, want := range cases {
		if got := SameSiteFromString(in); got != want {
			t.Errorf("SameSiteFromString(%q)=%v want %v", in, got, want)
		}
	}
}
