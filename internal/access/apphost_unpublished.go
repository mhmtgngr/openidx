package access

// A name under the apps domain that no enabled route serves is no
// application's and not the access service's: the edges send every name under
// the domain here, and nothing of the service router answers on one.

import (
	"net/http"
	"strings"
)

// isUnpublishedAppHost reports whether host, which no application holds, is a
// sub-domain of ACCESS_APPS_DOMAIN that is neither one of OpenIDX's own hosts
// nor a name services and probes call each other by.
func (s *Service) isUnpublishedAppHost(host string) bool {
	if s.config == nil {
		return false
	}
	// The name an edge reads: up to the first colon, whether or not a port
	// follows it. "name::" is no host and port, and kept whole it would be
	// under no domain.
	name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(host), "["), ":")
	name, _, _ = strings.Cut(name, "]")
	name = strings.TrimRight(strings.ToLower(name), ".")
	if isOpenIDXHost(s.config, name) || internalName(name) {
		return false
	}
	domain := strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s.config.AccessAppsDomain)), "*"), ".")
	return domain != "" && strings.HasSuffix(name, "."+domain)
}

// answerUnpublishedHost is the whole answer of such a name, on every path.
func answerUnpublishedHost(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"no application is published on this host"}`))
}
