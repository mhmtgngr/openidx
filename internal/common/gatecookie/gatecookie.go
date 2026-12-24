// Package gatecookie is the one place that knows the names of the cookies
// OpenIDX itself writes to sign a browser in: the access proxy's session
// cookie and pre-login cookie, and the identity provider's browser session.
//
// Over TLS each carries the __Host- prefix. A browser accepts such a cookie
// only from the host it names, with Secure, Path=/ and no Domain, so a page on
// a sibling host cannot plant one; the services read only that name then.
// Without TLS a browser refuses the prefix, so the plain name is used.
package gatecookie

import "strings"

// HostPrefix is the cookie name prefix that binds a cookie to its host.
const HostPrefix = "__Host-"

const (
	proxySession = "_openidx_proxy_session"
	proxyLogin   = "_openidx_proxy_login"
	sso          = "openidx_sso"
	consoleToken = "openidx_console_refresh"
)

func name(base string, tls bool) string {
	if tls {
		return HostPrefix + base
	}
	return base
}

// ProxySession is the name of the access proxy's session cookie. tls is the
// same answer that sets the cookie's Secure attribute.
func ProxySession(tls bool) string { return name(proxySession, tls) }

// ProxyLogin is the name of the cookie that binds a proxy sign-in to the
// browser that started it.
func ProxyLogin(tls bool) string { return name(proxyLogin, tls) }

// SSO is the name of the identity provider's browser session cookie.
func SSO(tls bool) string { return name(sso, tls) }

// ConsoleRefresh is the name of the cookie that holds the console's refresh
// token (oauth/console_token.go).
func ConsoleRefresh(tls bool) string { return name(consoleToken, tls) }

// ProxySessionNames are both names a proxy session cookie may arrive under,
// for a check that asks whether a request carries one at all.
func ProxySessionNames() []string { return []string{ProxySession(true), ProxySession(false)} }

// IsGate reports whether name is one of OpenIDX's sign-in cookies, under either
// form and in any case. Such a cookie is never forwarded to an application.
func IsGate(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, strings.ToLower(HostPrefix))
	return n == proxySession || n == proxyLogin || n == sso || n == consoleToken
}
