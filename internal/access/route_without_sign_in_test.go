package access

import (
	"strings"
	"testing"
)

func TestTheChecksARouteWithoutSignInLeavesOut(t *testing.T) {
	everything := ProxyRoute{
		AllowedRoles: []string{"r"}, AllowedGroups: []string{"g"}, PolicyIDs: []string{"p"},
		PostureCheckIDs: []string{"c"}, RequireDeviceTrust: true, AllowedCountries: []string{"TR"},
		MaxRiskScore: 50, RequireJustification: true, InlinePolicy: "x",
	}
	open := everything
	const all = "allowed_roles, allowed_groups, policy_ids, posture_check_ids, require_device_trust, allowed_countries, max_risk_score, require_justification"
	if got := strings.Join(checksLeftOut(&open), ", "); got != all {
		t.Errorf("left out %q, want %q", got, all)
	}
	signedIn, published := everything, everything
	signedIn.RequireAuth, published.RequiresApplication = true, true
	bare := ProxyRoute{MaxRiskScore: 100, InlinePolicy: "x"} // the default score rules nothing out
	for name, r := range map[string]*ProxyRoute{"signed in": &signedIn, "published": &published, "bare": &bare} {
		if got := routeWarning("", r, "http://geo.example.com"); got != "" {
			t.Errorf("%s: unexpected warning %q", name, got)
		}
	}
	if got := routeWarning("not registered.", &open, ""); !strings.HasPrefix(got, "not registered. ") || !strings.Contains(got, all) {
		t.Errorf("both warnings: %q", got)
	}
}
