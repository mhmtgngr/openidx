package access

// A PUBLISHED APPLICATION ALWAYS ASKS FOR SIGN-IN.
//
// Assigned people only is a property of a published route
// (requires_application, assignment_binds.go), and it is decided for a person:
// a request with no session has none. So a marked route asks for sign-in
// whatever its require_auth column says. Every place that decides on sign-in
// asks routeAsksSignIn; the stored row is not rewritten, so a row saved with
// sign-in off before is held from the first request after the upgrade.

import (
	"context"

	"go.uber.org/zap"
)

// routeAsksSignIn reports whether a request on route needs a person signed in
// (or a credential decided in a person's place).
func routeAsksSignIn(route *ProxyRoute) bool {
	return route != nil && (route.RequireAuth || route.RequiresApplication)
}

// publishedRouteSignInRefusal answers a save that would switch sign-in off on a
// published route.
const publishedRouteSignInRefusal = "require_auth: a published application always asks for sign-in; " +
	"to serve something without sign-in, unpublish it or make a separate route by hand"

// publishedRoutesWithSignInOff names the published routes whose row still says
// sign-in is off. The proxy asks for it anyway, so what was served to anyone is
// no longer; an administrator decides how to serve it, so the doctor repairs
// nothing.
func (s *Service) publishedRoutesWithSignInOff(ctx context.Context) []Finding {
	//orgscope:ignore Relations & Integrity Doctor: published-route sign-in scan across the whole install (all orgs by design)
	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id::text, r.name, COALESCE(r.host, r.from_url) FROM proxy_routes r
		 WHERE r.enabled AND r.requires_application AND NOT COALESCE(r.require_auth, false)
		 ORDER BY r.name, r.id`)
	if err != nil {
		s.logger.Warn("doctor: could not read which published routes have sign-in off", zap.Error(err))
		return nil
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var id, name, host string
		if rows.Scan(&id, &name, &host) == nil {
			out = append(out, Finding{CheckID: "route-tile", Domain: "apps", Severity: "warn", Status: "drift",
				Subject: id, Detail: "route " + name + " (" + host + ") is published and stored with sign-in off; " +
					"the proxy asks for sign-in all the same",
				Action: "save the route, or unpublish it and make a route by hand for what is public"})
		}
	}
	return out
}
