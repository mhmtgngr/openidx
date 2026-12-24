package access

import (
	"slices"
	"testing"
)

// A published route whose application is missing admits no service token and
// no overlay identity under enforcement. A route the publish paths did not make
// keeps the rules it has always had.
func TestAServiceTokenCannotReachAPublishedApp(t *testing.T) {
	published := &ProxyRoute{RequiresApplication: true}
	if why := routeNeedsAPerson(published, ""); why == "" {
		t.Error("a published route with no application admits a service token")
	}
	if why := routeNeedsAPerson(published, "app-1"); why == "" {
		t.Error("a published route with an application admits a service token")
	}
	if why := routeNeedsAPerson(&ProxyRoute{}, ""); why != "" {
		t.Errorf("a generic route with no application refuses service tokens as it always did: %q", why)
	}
}

func TestAPublishedRouteWithoutApplicationIsDialableByNobodyUnderEnforcement(t *testing.T) {
	const blanket = "#access-proxy-clients"
	cases := []struct {
		name     string
		route    DesiredRoute
		enforce  bool
		wantNone bool     // no identity may dial it: the roles name no blanket grant
		want     []string // otherwise the exact roles
	}{
		{
			name:     "published, no application, enforced: nobody",
			route:    DesiredRoute{RequiresApplication: true},
			enforce:  true,
			wantNone: true,
		},
		{
			name:     "published, no application, flag off: nobody",
			route:    DesiredRoute{RequiresApplication: true},
			enforce:  false,
			wantNone: true,
		},
		{
			name:    "published with its application, flag off: the application's assignees",
			route:   DesiredRoute{RequiresApplication: true, ApplicationID: "app-1"},
			enforce: false,
			want:    []string{"#app-app-1"},
		},
		{
			name:    "generic route with an application, flag off: beside the blanket grant, as today",
			route:   DesiredRoute{ApplicationID: "app-1"},
			enforce: false,
			want:    []string{blanket, "#app-app-1"},
		},
		{
			name:    "published with its application, enforced: the application's assignees",
			route:   DesiredRoute{RequiresApplication: true, ApplicationID: "app-1"},
			enforce: true,
			want:    []string{"#app-app-1"},
		},
		{
			name:    "generic route, no application, enforced: the blanket grant, as today",
			route:   DesiredRoute{},
			enforce: true,
			want:    []string{blanket},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roles, _ := desiredDialRoles(tc.route, blanket, tc.enforce)
			if tc.wantNone {
				if slices.Contains(roles, blanket) || len(roles) == 0 {
					t.Fatalf("roles %v: the blanket grant must not be there, and the policy must name some role", roles)
				}
				return
			}
			if !slices.Equal(roles, tc.want) {
				t.Fatalf("roles %v, want %v", roles, tc.want)
			}
		})
	}
}
