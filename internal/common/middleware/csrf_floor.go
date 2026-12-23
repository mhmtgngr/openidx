package middleware

import (
	"net/http"
	"strings"
)

// CrossOriginWrite is CSRFProtection's verdict on a request whose caller has
// already seen the session cookie on it, and the message the middleware
// answers a refusal with. The access proxy's request barrier uses it on
// application hosts, where the middleware is not mounted, so that observing
// refuses exactly what the middleware refused (csrf_floor_test.go holds the two
// together).
func CrossOriginWrite(r *http.Request, trustedDomain string) (refused bool, message string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false, ""
	}
	if r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		return false, ""
	}
	ownHost, trusted := requestHost(r.Host), strings.TrimSpace(trustedDomain)
	source := r.Header.Get("Origin")
	if source == "" {
		source = r.Header.Get("Referer")
	}
	switch {
	case source == "":
		return true, "missing origin header"
	case isAllowedSource(source, ownHost, trusted):
		return false, ""
	}
	return true, "cross-origin request blocked"
}
