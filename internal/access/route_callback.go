package access

// THE SIGN-IN RETURN ADDRESS OF A ROUTE SAVED THROUGH THE ROUTE API.
//
// /oauth/authorize accepts only a redirect_uri the access-proxy client holds.
// Publishing registers it; the route API (create, update, quick create, bulk)
// does the same here, so a route made there can sign people in. Nothing is
// ever removed: deleting or moving a route leaves its address registered, as
// publishing does.

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// callbackHostName is what may be written into the client's address list. A
// from_url can hold other bytes in its host ('*', a quote).
var callbackHostName = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

// registerRouteCallback registers https://<host>/access/.auth/callback for a
// saved route that is enabled, asks for sign-in and has a host of its own. It
// returns what to tell the caller when that could not be done, else "". The
// save stands either way.
func (s *Service) registerRouteCallback(ctx context.Context, fromURL string, requireAuth, enabled bool) string {
	if !requireAuth || !enabled {
		return ""
	}
	const warning = "the sign-in return address could not be registered on the access-proxy client, " +
		"so nobody can sign in on this route's host until it is"
	// The host the route is matched by (proxy_routes.host).
	host, err := s.routeAddressHost(ctx, fromURL)
	if err != nil {
		s.logger.Warn("route: the sign-in return address was not registered", zap.Error(err))
		return warning
	}
	// No host (a path, tcp://), OpenIDX's own, or an internal name: not a host
	// of the route's own.
	if host == "" || isOpenIDXHost(s.config, host) || internalName(host) {
		return ""
	}
	if !callbackHostName.MatchString(host) {
		s.logger.Warn("route: the sign-in return address was not registered; the host is not a host name",
			logsafe.String("host", host))
		return warning
	}
	address := fromURL
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	// The browser names a port in Host, and so in redirect_uri, only when it is
	// not the scheme's own.
	if u, perr := url.Parse(address); perr == nil {
		if port := u.Port(); port != "" && !(port == "443" && strings.EqualFold(u.Scheme, "https")) &&
			!(port == "80" && strings.EqualFold(u.Scheme, "http")) {
			host = fmt.Sprintf("%s:%s", host, port)
		}
	}
	if err := s.addAccessProxyCallback(ctx, host); err != nil {
		s.logger.Warn("route: failed to register access-proxy callback", zap.Error(err))
		return warning
	}
	return ""
}
