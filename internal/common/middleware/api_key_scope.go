package middleware

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// legacyRotatedKeyScope is what key rotation used to write in place of the
// key's scopes. It never named an API, so it restricts nothing.
const legacyRotatedKeyScope = "service_account"

var apiKeyScopePattern = regexp.MustCompile(`^(read|write):[a-z0-9]+(-[a-z0-9]+)*$`)

// ValidAPIKeyScope reports whether scope has the form an API key can be
// limited by: read:<resource> or write:<resource>.
func ValidAPIKeyScope(scope string) bool { return apiKeyScopePattern.MatchString(scope) }

// apiKeyScopeResources names the API paths whose scope is not their own first
// segment.
var apiKeyScopeResources = map[string]string{
	"audit-log":       "audit",
	"audit-retention": "audit",
	"audit-archives":  "audit",
	"login-history":   "audit",
}

// apiKeyScopeFor returns the scope a request needs. The resource is the first
// segment of the route after /api/v1; GET and HEAD read, everything else
// writes. "" means no scope covers the route.
func apiKeyScopeFor(method, route string) string {
	resource, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(route, "/api/v1"), "/"), "/")
	if resource == "" {
		return ""
	}
	if name, ok := apiKeyScopeResources[resource]; ok {
		resource = name
	}
	if method == http.MethodGet || method == http.MethodHead {
		return "read:" + resource
	}
	return "write:" + resource
}

// apiKeyMayCall reports whether a key with these scopes may make the request,
// and the scope it needs. A key without scopes is not limited by them; one with
// scopes reaches only what they name, and write does not include read.
func apiKeyMayCall(scopes []string, method, route string) (needed string, ok bool) {
	limits := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == legacyRotatedKeyScope })
	if len(limits) == 0 {
		return "", true
	}
	needed = apiKeyScopeFor(method, route)
	return needed, needed != "" && slices.Contains(limits, needed)
}
