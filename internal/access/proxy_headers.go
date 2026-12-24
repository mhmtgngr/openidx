package access

// HEADER FIDELITY ON THE APPLICATION PATH (design slice 3c).
//
// What an application receives and what the browser receives from it are
// decided here, next to the proxy: which requests are never carried (TRACE,
// CONNECT, protocol upgrades other than a WebSocket), the scheme the edge
// declared, and the response headers the proxy may touch: Set-Cookie lines that
// name the proxy's own cookie or widen the Domain, a 101 answer nobody asked
// for, a Content-Type it must not sniff, and the headers it adds where the
// application sent none (HSTS over HTTPS; frame-ancestors 'self' and nosniff,
// each switchable per route). Everything else in a response is the application's
// and is passed through.

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/middleware"
)

// errUnaskedSwitch is the error the response hook returns for a 101 answer the
// client did not ask for. The proxy's error handler answers 502 with it.
var errUnaskedSwitch = errors.New("the application switched protocols, which the client did not ask for")

// refuseUnproxyable decides whether a request is carried at all. status 0 means
// it is; otherwise status and reason are the refusal, given before the route,
// the session or the upstream is looked at.
//
// Methods: TRACE echoes the request, the injected identity headers included,
// to the script that sent it; CONNECT asks for a tunnel, and the proxy is not
// one. Both are 405.
//
// Upgrades: an upgrade is carried only when it is a GET whose Upgrade header is
// exactly one line naming websocket. A list (websocket, h2c), another protocol
// or a second line is refused. An Upgrade header without the Connection token
// is not an upgrade and is dropped by the transport, so it is carried.
func refuseUnproxyable(r *http.Request) (status int, reason string) {
	switch r.Method {
	case http.MethodTrace, http.MethodConnect:
		return http.StatusMethodNotAllowed, "method not allowed on an application"
	}
	if !hasConnectionToken(r.Header, "upgrade") {
		return 0, ""
	}
	if !websocketRequested(r) {
		return http.StatusForbidden, "only a WebSocket upgrade is carried"
	}
	return 0, ""
}

// websocketRequested is true for a GET that asks for exactly one upgrade, to
// websocket, with the Connection token that makes it an upgrade.
func websocketRequested(r *http.Request) bool {
	if r.Method != http.MethodGet || !hasConnectionToken(r.Header, "upgrade") {
		return false
	}
	values := r.Header.Values("Upgrade")
	return len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "websocket")
}

// answersWebSocket is true for a 101 response that names websocket with the
// Connection token, the answer to websocketRequested.
func answersWebSocket(h http.Header) bool {
	values := h.Values("Upgrade")
	return hasConnectionToken(h, "upgrade") && len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "websocket")
}

// hasConnectionToken reports whether one of the Connection header lines lists
// token (case-insensitively), among any others.
func hasConnectionToken(h http.Header, token string) bool {
	for _, line := range h.Values("Connection") {
		for _, t := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// clientScheme is the scheme the application is told the client used. The
// connection's own TLS wins. Otherwise a forwarded scheme is believed only from
// a trusted hop (middleware.TrustedPeer) and only when it is http or https; the
// first element of a list is the edge's answer. Any other value, and any claim
// from an untrusted peer, is http.
func clientScheme(r *http.Request, trustedPeer bool) string {
	if r.TLS != nil {
		return "https"
	}
	if !trustedPeer {
		return "http"
	}
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	switch v := strings.ToLower(strings.TrimSpace(first)); v {
	case "https", "http":
		return v
	}
	return "http"
}

// isProxyCookieName names the cookies OpenIDX itself writes to sign a browser
// in: the proxy's session cookie and its pre-login cookie, and the sign-in
// cookie of the identity provider, each with and without the __Host- prefix
// and in any case (gatecookie). An application's Set-Cookie with one of these
// names is dropped: on the application's own host the browser would accept it,
// __Host- prefix included, and send it back to the proxy as the proxy's own.
func isProxyCookieName(name string) bool {
	return gatecookie.IsGate(name)
}

// filterSetCookie rewrites the application's Set-Cookie lines for the browser.
// It works on the raw lines: a line that needs no change is returned byte for
// byte, and a changed line keeps its other attributes as they were sent.
//
// A line is dropped when its name is one of the proxy's, or when it has no name
// and its value is one (the browser sends "name=value" back for a nameless
// cookie). A Domain attribute that names a domain wider than appHost (a parent
// of it) is removed, and so is every other Domain attribute on the line, since
// the browser takes the last one. A Domain equal to appHost, unrelated to it or
// narrower is left alone: the browser refuses those itself, and removing them
// would make a refused cookie an accepted one.
func filterSetCookie(lines []string, appHost string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, ";")
		name, value, _ := strings.Cut(parts[0], "=")
		if name = strings.TrimSpace(name); name == "" {
			// A nameless cookie: the browser names it by its value.
			name, _, _ = strings.Cut(strings.TrimSpace(value), "=")
		}
		if isProxyCookieName(name) {
			continue
		}
		if !wideDomain(parts[1:], appHost) {
			out = append(out, line)
			continue
		}
		kept := parts[:1]
		for _, attr := range parts[1:] {
			if attrName, _, _ := strings.Cut(strings.TrimSpace(attr), "="); strings.EqualFold(strings.TrimSpace(attrName), "domain") {
				continue
			}
			kept = append(kept, attr)
		}
		out = append(out, strings.Join(kept, ";"))
	}
	return out
}

// wideDomain reports whether one of the cookie's Domain attributes names a
// domain that is a parent of appHost.
func wideDomain(attrs []string, appHost string) bool {
	for _, attr := range attrs {
		attrName, val, ok := strings.Cut(strings.TrimSpace(attr), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(attrName), "domain") {
			continue
		}
		domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(val), "."))
		if domain != "" && strings.HasSuffix(appHost, "."+domain) {
			return true
		}
	}
	return false
}

// The headers the proxy adds to an application's answer when the application
// sent none (design slice 3c). Each is a fixed value; a route switches the two
// that protect a page from another site off (frame_ancestors_off, nosniff_off).
const (
	hstsHeader        = "Strict-Transport-Security"
	hstsValue         = "max-age=31536000"
	cspHeader         = "Content-Security-Policy"
	frameAncestorsCSP = "frame-ancestors 'self'"
	nosniffHeader     = "X-Content-Type-Options"
)

// applicationResponseHook is the ModifyResponse of one application request. It
// runs before the answer is copied to the browser.
//
// A 101 is passed on only for a WebSocket the client asked for; anything else
// is an error, which the proxy answers with 502 and does not tunnel. Set-Cookie
// lines are filtered (filterSetCookie). An application that sent no
// Content-Type gets none: w.Header() holding the key with no value stops
// net/http from sniffing one.
//
// HSTS is set on every answer when scheme is https, replacing the application's
// value. The writer's copy, set by applicationHSTS for the proxy's own answers,
// is removed here so that the answer's copy is the only one sent. For an answer
// other than a switch, the framing and nosniff headers are added unless the
// application sent its own or the route switched them off (applyFramingAndSniffing).
func applicationResponseHook(w http.ResponseWriter, in *http.Request, appHost string, route *ProxyRoute, scheme string) func(*http.Response) error {
	return func(res *http.Response) error {
		if res.StatusCode == http.StatusSwitchingProtocols {
			if !websocketRequested(in) || !answersWebSocket(res.Header) {
				return errUnaskedSwitch
			}
		}
		if _, ok := res.Header["Content-Type"]; !ok {
			w.Header()["Content-Type"] = nil
		}
		if lines, ok := res.Header["Set-Cookie"]; ok {
			kept := filterSetCookie(lines, appHost)
			if len(kept) == 0 {
				delete(res.Header, "Set-Cookie")
			} else {
				res.Header["Set-Cookie"] = kept
			}
		}
		w.Header().Del(hstsHeader)
		if scheme == "https" {
			res.Header.Set(hstsHeader, hstsValue)
		}
		if res.StatusCode != http.StatusSwitchingProtocols {
			applyFramingAndSniffing(res.Header, route)
		}
		return nil
	}
}

// applyFramingAndSniffing adds frame-ancestors 'self' and nosniff to h, the
// application's response headers, for the parts the application left out.
//
// A framing policy counts as the application's when it sent X-Frame-Options (any
// value) or an enforced Content-Security-Policy with a frame-ancestors
// directive; Content-Security-Policy-Report-Only does not. Adding the proxy's
// policy over X-Frame-Options would make browsers ignore the application's, so
// such an answer is left as it is. The frame policy is added beside any other
// policy the application sent, since every policy must allow a frame.
func applyFramingAndSniffing(h http.Header, route *ProxyRoute) {
	if !route.FrameAncestorsOff && !framingDecidedByOrigin(h) {
		h.Add(cspHeader, frameAncestorsCSP)
	}
	if !route.NosniffOff {
		if _, ok := h[nosniffHeader]; !ok {
			h.Set(nosniffHeader, "nosniff")
		}
	}
}

// framingDecidedByOrigin reports whether the application's answer already says
// where it may be framed.
func framingDecidedByOrigin(h http.Header) bool {
	if _, ok := h["X-Frame-Options"]; ok {
		return true
	}
	for _, line := range h.Values(cspHeader) {
		for _, policy := range strings.Split(line, ",") {
			for _, directive := range strings.Split(policy, ";") {
				name, _, _ := strings.Cut(strings.TrimSpace(directive), " ")
				if strings.EqualFold(name, "frame-ancestors") {
					return true
				}
			}
		}
	}
	return false
}

// applicationHSTS sets HSTS on the proxy's own answers on an application host
// (a refusal, a sign-in redirect, a 502) when the request arrived over HTTPS:
// on the connection, or from a trusted hop that declared https. The application's
// answers get their HSTS in applicationResponseHook. It runs first on the chain,
// so every answer of the chain carries it.
func applicationHSTS(c *gin.Context) {
	if clientScheme(c.Request, middleware.TrustedPeer(c.Request.RemoteAddr)) == "https" {
		c.Header(hstsHeader, hstsValue)
	}
	c.Next()
}
