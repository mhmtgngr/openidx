package access

import (
	"encoding/json"
	"testing"

	"go.uber.org/zap"
)

// A pool-backed route is served by APISIX straight from the pool, so a route
// with an inline policy and no sign-in must ask decide too, or the edge never
// judges the rule.

const decideURI = "http://access-service:8007/api/v1/access/auth/decide"

// edgePlugins is the plugins of each rendered object, by object name.
func edgePlugins(t *testing.T, objs []apisixRoute) map[string]map[string]interface{} {
	t.Helper()
	out := map[string]map[string]interface{}{}
	for _, o := range objs {
		var obj struct {
			Plugins map[string]interface{} `json:"plugins"`
		}
		if err := json.Unmarshal(o.body, &obj); err != nil {
			t.Fatalf("unmarshal route: %v", err)
		}
		out[o.name] = obj.Plugins
	}
	return out
}

func TestAnAnonymousEdgeRouteAsksDecideOnlyWhenItHasARule(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		requireAuth, hasRule bool
		forwardAuth, flow    bool
	}{
		{name: "no sign-in, no rule"},
		{name: "no sign-in, a rule", hasRule: true, forwardAuth: true},
		{name: "sign-in", requireAuth: true, forwardAuth: true, flow: true},
		{name: "sign-in and a rule", requireAuth: true, hasRule: true, forwardAuth: true, flow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := edgeRoute{id: "a", name: "a", host: "app.example.test", toURL: "http://10.0.0.9:8080",
				requireAuth: tc.requireAuth, hasRule: tc.hasRule}
			objs, err := buildEdgeRoute(r, nil, decideURI, zap.NewNop())
			if err != nil {
				t.Fatalf("buildEdgeRoute: %v", err)
			}
			plugins := edgePlugins(t, objs)
			if _, got := plugins["oidx-route-a"]["forward-auth"]; got != tc.forwardAuth {
				t.Errorf("forward-auth = %v, want %v", got, tc.forwardAuth)
			}
			if _, got := plugins["oidx-route-a-auth"]; got != tc.flow {
				t.Errorf("sign-in flow route = %v, want %v", got, tc.flow)
			}
			// With nowhere to ask, a route that needs an answer is not rendered.
			objs, err = buildEdgeRoute(r, nil, "", zap.NewNop())
			if tc.forwardAuth != (err != nil) || tc.forwardAuth != (len(objs) == 0) {
				t.Errorf("with no forward-auth endpoint: %d objects, err %v", len(objs), err)
			}
		})
	}
}
