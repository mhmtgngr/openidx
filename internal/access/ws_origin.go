package access

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// maxWebSocketMessage bounds one message from a browser or an agent: a session
// description, a clipboard, a paste into a terminal. Without a bound the whole
// message is held in memory, whatever its size.
const maxWebSocketMessage = 1 << 20

// webSocketOrigin is the CheckOrigin of the service's own sockets. A browser
// names the page that opens the socket, and only a page of this site or of a
// configured origin may; an agent names none. Names are compared without the
// port, which an edge may leave out of Host.
func webSocketOrigin(configured []string) func(*http.Request) bool {
	return func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" || slices.Contains(configured, "*") || slices.Contains(configured, origin) {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" {
			return false
		}
		name := strings.ToLower(u.Hostname())
		// A page cannot set either header on a socket it opens.
		return name == hostName(r.Host) || name == hostName(r.Header.Get("X-Forwarded-Host"))
	}
}

func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}
