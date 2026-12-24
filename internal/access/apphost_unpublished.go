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
	if s.config == nil || isOpenIDXHost(s.config, host) || internalName(host) {
		return false
	}
	domain := strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s.config.AccessAppsDomain)), "*"), ".")
	return domain != "" && strings.HasSuffix(strings.TrimRight(routeHostName(host), "."), "."+domain)
}

// answerUnpublishedHost is the whole answer of such a name, on every path.
func answerUnpublishedHost(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"no application is published on this host"}`))
}
