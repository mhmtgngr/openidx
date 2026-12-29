package access

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/gatecookie"
)

// proxyIdentityHeaders tell an upstream who the caller is. The proxy writes
// them from the verified session and from nothing else: a caller's own copies
// are deleted before anything is written, and a route's custom_headers cannot
// set them. The list is the X-Forwarded-* identity names the proxy and
// forward-auth write, the ones oauth2-proxy writes in the same namespace, and
// the overlay's X-Ziti-Identity; proxyIdentityHeaderPrefix adds oauth2-proxy's
// X-Auth-Request-* family, which an application moved from behind oauth2-proxy
// still believes.
var proxyIdentityHeaders = []string{
	"X-Forwarded-User",
	"X-Forwarded-Email",
	"X-Forwarded-Name",
	"X-Forwarded-Roles",
	"X-Forwarded-Groups",
	"X-Forwarded-Preferred-Username",
	"X-Forwarded-Access-Token",
	"X-Forwarded-Route",
	"X-Risk-Score",
	"X-Ziti-Identity",
}

const proxyIdentityHeaderPrefix = "X-Auth-Request-"

// oauth2ProxyIdentityHeaders are the X-Auth-Request-* headers oauth2-proxy
// writes and reads. Configuration the access service generates for another
// proxy -- an APISIX route, an nginx location -- cannot remove a header by
// prefix, so it names these.
var oauth2ProxyIdentityHeaders = []string{
	"X-Auth-Request-User",
	"X-Auth-Request-Email",
	"X-Auth-Request-Preferred-Username",
	"X-Auth-Request-Groups",
	"X-Auth-Request-Access-Token",
	"X-Auth-Request-Redirect",
}

// namedIdentityHeaders is every identity header by name: proxyIdentityHeaders
// and the X-Auth-Request-* ones oauth2-proxy uses. It is the list generated
// edge and BrowZer configuration removes from a caller's request, where
// isProxyIdentityHeader's prefix cannot be written.
func namedIdentityHeaders() []string {
	return append(append([]string{}, proxyIdentityHeaders...), oauth2ProxyIdentityHeaders...)
}

// edgeHopHeaders are the provenance headers the edge writes itself on the way
// to an upstream, so they stay in this spelling; another spelling of one is only
// ever the client's.
var edgeHopHeaders = []string{
	"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Real-IP",
}

// edgeRemovedHeaders is what an edge route removes from a caller's request:
// the headers deleteProxyOwnedHeaders removes on the built-in proxy, by name,
// except those the edge writes itself. The edge removes a header by its exact
// name and passes one spelled with underscores on, while a CGI-style application
// reads both as one, so every mix of the two is named. A family known only by
// its prefix is named by the members known to be used.
var edgeRemovedHeaders = sync.OnceValue(func() []string {
	hop := map[string]bool{}
	for _, h := range edgeHopHeaders {
		hop[h] = true
	}
	names := namedIdentityHeaders()
	names = append(names, clientAssertedHeaders...)
	names = append(names, organizationHeaders...)
	names = append(names, provenanceHeaders...)
	names = append(names, "X-Forwarded-Uri", "X-Forwarded-Method")
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		for _, spelling := range headerSpellings(name) {
			if !hop[spelling] && !seen[spelling] {
				seen[spelling] = true
				out = append(out, spelling)
			}
		}
	}
	return out
})

// headerSpellings is name with each of its hyphens as a hyphen or an
// underscore, name itself first.
func headerSpellings(name string) []string {
	parts := strings.Split(name, "-")
	out := []string{parts[0]}
	for _, part := range parts[1:] {
		next := make([]string, 0, 2*len(out))
		for _, sep := range []string{"-", "_"} {
			for _, head := range out {
				next = append(next, head+sep+part)
			}
		}
		out = next
	}
	return out
}

// foldedHeaderName is name as a CGI-style stack (PHP, WSGI, Rack) reads it:
// to those, X_Forwarded_User and X-Forwarded-User are one variable.
func foldedHeaderName(name string) string {
	return http.CanonicalHeaderKey(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
}

// isProxyIdentityHeader reports whether name, in any case and with hyphens or
// underscores, is one of the headers only the proxy may write.
func isProxyIdentityHeader(name string) bool {
	folded := foldedHeaderName(name)
	for _, h := range proxyIdentityHeaders {
		if folded == http.CanonicalHeaderKey(h) {
			return true
		}
	}
	return strings.HasPrefix(folded, proxyIdentityHeaderPrefix)
}

// identityCustomHeader returns the first of a route's custom_headers that only
// the proxy may write, or "" when there is none. The route API refuses such a
// route rather than store a header proxyRewrite would then skip in silence.
func identityCustomHeader(headers map[string]string) string {
	var names []string
	for name := range headers {
		if isProxyIdentityHeader(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return names[0]
}

// provenanceHeaders say where a request came from and what was asked for.
// Applications believe them from a proxy, so a client's copy goes too. The
// proxy writes some of them itself and invents no value for the others.
var provenanceHeaders = []string{
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP",
	"X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Ssl", "X-Forwarded-Scheme",
	"X-Original-URL", "X-Rewrite-URL", "X-Original-Host",
}

// clientAssertedHeaders are further names applications trust from a proxy in
// front of them, for identity or a client certificate. Toward the application
// the proxy is the only hop that speaks for the client, so a client's copy of
// one, and of any X-Forwarded-* header (forwardedHeaderPrefix), goes too. The
// proxy writes none of them; a route's custom_headers may (they are written
// after the removal, and are not identity headers to isProxyIdentityHeader).
var clientAssertedHeaders = []string{
	"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email",
	"X-Remote-User", "X-WEBAUTH-USER", "X-Authenticated-User", "X-Authenticated-Groups",
	"X-Client-Cert", "X-Client-DN",
	"X-SSL-Client-Cert", "X-SSL-Client-DN", "X-SSL-Client-Verify",
	"SSL-Client-Cert", "SSL-Client-Verify", "SSL-Client-Subject-DN", "SSL-Client-Issuer-DN",
}

// organizationHeaders name an organization to OpenIDX's own services
// (internal/common/middleware/tenant_resolver.go). Toward an application a
// client's copy would read as OpenIDX's word, so it goes like the client-asserted
// ones; the proxy writes neither, and a route's custom_headers may.
var organizationHeaders = []string{"X-Org-Slug", "X-Org-ID"}

const forwardedHeaderPrefix = "X-Forwarded-"

func isClientAssertedHeader(name string) bool {
	folded := foldedHeaderName(name)
	for _, list := range [][]string{clientAssertedHeaders, organizationHeaders} {
		for _, h := range list {
			if folded == http.CanonicalHeaderKey(h) {
				return true
			}
		}
	}
	return strings.HasPrefix(folded, forwardedHeaderPrefix)
}

// deleteProxyOwnedHeaders removes from an outbound request every header the
// proxy alone may assert about the caller and the request: the identity headers,
// the provenance ones, the client-asserted ones and the organization ones, in
// either spelling.
func deleteProxyOwnedHeaders(h http.Header) {
	for name := range h {
		if isProxyIdentityHeader(name) || isProvenanceHeader(name) || isClientAssertedHeader(name) {
			delete(h, name)
		}
	}
}

func isProvenanceHeader(name string) bool {
	folded := foldedHeaderName(name)
	for _, p := range provenanceHeaders {
		if folded == http.CanonicalHeaderKey(p) {
			return true
		}
	}
	return false
}

// stripProxySessionCookie removes OpenIDX's sign-in cookies (gatecookie.IsGate:
// the proxy session, the pre-login and the SSO cookie, under either name) from
// h's Cookie header and leaves every other cookie as the browser sent it. They
// are the proxy's credentials: the applications behind it are never sent them.
// It reports whether there was one to remove.
func stripProxySessionCookie(h http.Header) bool {
	lines := h.Values("Cookie")
	kept := make([]string, 0, len(lines))
	removed := false
	for _, line := range lines {
		if !strings.Contains(strings.ToLower(line), "openidx") {
			kept = append(kept, line)
			continue
		}
		var parts []string
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if name, _, _ := strings.Cut(p, "="); gatecookie.IsGate(name) {
				removed = true
				continue
			}
			if p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) > 0 {
			kept = append(kept, strings.Join(parts, "; "))
		}
	}
	if !removed {
		return false
	}
	h.Del("Cookie")
	for _, line := range kept {
		h.Add("Cookie", line)
	}
	return true
}

// removeHeaderValue deletes the values of h[name] equal to value and keeps the
// rest.
func removeHeaderValue(h http.Header, name, value string) {
	vals := h.Values(name)
	if len(vals) == 0 {
		return
	}
	h.Del(name)
	for _, v := range vals {
		if v != value {
			h.Add(name, v)
		}
	}
}

// sessionHost is the name a proxy session is bound to: the host the browser
// addressed, without a port, in lower case. The session cookie is host-only
// (it names no Domain), and a browser sends a cookie to its host on any port,
// so this is exactly the set of requests the cookie was issued for.
func sessionHost(host string) string {
	h := strings.TrimSpace(host)
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
}

// browserHost is the host the browser addressed: the request's own Host,
// unless an edge that rewrote it to the service's internal name passed the
// original on in X-Forwarded-Host, which is also where the callback takes the
// host of its redirect_uri from.
func (s *Service) browserHost(c *gin.Context) string {
	host := c.Request.Host
	internal := s.config != nil && host == fmt.Sprintf("access-service:%d", s.config.Port)
	if host == "" || internal {
		if fwd, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Host"), ","); strings.TrimSpace(fwd) != "" {
			host = strings.TrimSpace(fwd)
		}
	}
	return host
}

// writeForwardAuthHeaders puts on an allowing forward-auth answer the request
// headers the edge is to give the upstream in place of the caller's.
//
// The edge's forward-auth plugin copies the headers it lists as upstream
// headers from this answer onto the upstream request, and passes the caller's
// own copy of any header the answer leaves out. So every identity header is
// answered, empty where the route needs no sign-in or the session lacks the
// value, rather than left to the caller. A Cookie header that carried the
// proxy's session cookie is answered without it, and an Authorization header
// the access service authenticated this request with is answered empty.
// Written with Header().Set, because gin's c.Header deletes a header whose
// value is empty, which here would hand the caller's copy through.
func writeForwardAuthHeaders(c *gin.Context, session *ProxySession, routeName string, riskScore string, consumedAuthorization bool) {
	h := c.Writer.Header()
	var user, email, name, roles string
	if session != nil {
		user, email, name, roles = session.UserID, session.Email, session.Name, strings.Join(session.Roles, ",")
	}
	h.Set("X-Forwarded-User", user)
	h.Set("X-Forwarded-Email", email)
	h.Set("X-Forwarded-Name", name)
	h.Set("X-Forwarded-Roles", roles)
	h.Set("X-Forwarded-Route", routeName)
	h.Set("X-Risk-Score", riskScore)

	cookies := http.Header{"Cookie": c.Request.Header.Values("Cookie")}
	if stripProxySessionCookie(cookies) {
		h.Set("Cookie", strings.Join(cookies.Values("Cookie"), "; "))
	}
	if consumedAuthorization {
		h.Set("Authorization", "")
	}
}
