package access

import (
	"strings"
)

// checksLeftOut names the settings of route that need a signed-in person and so
// do nothing while the route asks for no sign-in: only its inline policy is
// judged then (proxy_rule_anonymous.go). It is empty for a route that asks.
func checksLeftOut(route *ProxyRoute) []string {
	if routeAsksSignIn(route) {
		return nil
	}
	var out []string
	for _, check := range []struct {
		name string
		set  bool
	}{
		{"allowed_roles", len(route.AllowedRoles) > 0},
		{"allowed_groups", len(route.AllowedGroups) > 0},
		{"policy_ids", len(route.PolicyIDs) > 0},
		{"posture_check_ids", len(route.PostureCheckIDs) > 0},
		{"require_device_trust", route.RequireDeviceTrust},
		{"allowed_countries", len(route.AllowedCountries) > 0},
		{"max_risk_score", route.MaxRiskScore > 0 && route.MaxRiskScore < 100},
		{"require_justification", route.RequireJustification},
	} {
		if check.set {
			out = append(out, check.name)
		}
	}
	return out
}

// routeWarning is what to tell the administrator who saved route: what kept
// its sign-in address from being registered, the checks it leaves out, and a
// country condition that no location service can judge.
func routeWarning(callback string, route *ProxyRoute, geoIPServiceURL string) string {
	var parts []string
	if callback != "" {
		parts = append(parts, callback)
	}
	if left := checksLeftOut(route); len(left) > 0 {
		parts = append(parts, "This route asks for no sign-in, so these settings are not enforced: "+
			strings.Join(left, ", ")+". Only its inline policy is.")
	} else if len(route.AllowedCountries) > 0 && geoIPServiceURL == "" {
		parts = append(parts, "GEOIP_SERVICE_URL is not set, so no address is looked up and allowed_countries is not enforced.")
	}
	return strings.Join(parts, " ")
}
