package access

import (
	"strings"

	"github.com/gin-gonic/gin"
)

// callbackScheme is the scheme of the sign-in's return address. /oauth/authorize
// accepts only an address the access-proxy client holds, so the rule is about
// which registered address is meant, and not about how this hop was reached.
//
// On a host a route serves (HostHandler put the route in the context) whose
// from_url is https, it is https, which the address was registered from (the
// publish paths register https://<host>/access/.auth/callback). No header is
// read: an edge that ends TLS signs people in without being a trusted hop, and
// a client cannot choose the scheme.
//
// Everywhere else there is nothing that settles it: on OpenIDX's own host, where
// path routes sign in, there is no route to read, and a route stored as
// http:// (quick create writes these) is served over HTTPS by many installs.
// There it is the connection's TLS, else the first value of X-Forwarded-Proto
// when it is http or https, else http. The header is taken from any hop,
// because it only chooses between two addresses that each have to be
// registered, and a default install's edge is not a trusted hop.
//
// What the application is told (clientScheme) is a different rule and stays one.
func (s *Service) callbackScheme(c *gin.Context) string {
	if route, ok := c.Request.Context().Value(applicationRouteKey{}).(*ProxyRoute); ok {
		if scheme, _, found := strings.Cut(route.FromURL, "://"); !found || !strings.EqualFold(scheme, "http") {
			return "https"
		}
	}
	if c.Request.TLS != nil {
		return "https"
	}
	first, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Proto"), ",")
	if strings.EqualFold(strings.TrimSpace(first), "https") {
		return "https"
	}
	return "http"
}
