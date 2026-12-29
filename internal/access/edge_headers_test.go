package access

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// The edge removes a header by its exact name and passes X_Forwarded_User on,
// which a CGI-style application reads as X-Forwarded-User. What the built-in
// proxy removes, a route the edge serves itself removes as well.
func TestAnEdgeRouteRemovesWhatTheBuiltInProxyRemoves(t *testing.T) {
	objs, err := buildEdgeRoute(edgeRoute{id: "a", name: "a", host: "app.example.test", toURL: "http://10.0.0.9:8080", requireAuth: true},
		nil, decideURI, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	for name, plugins := range edgePlugins(t, objs) {
		rewrite, _ := plugins["proxy-rewrite"].(map[string]interface{})
		headers, _ := rewrite["headers"].(map[string]interface{})
		list, _ := headers["remove"].([]interface{})
		var removed []string
		for _, h := range list {
			removed = append(removed, h.(string))
		}
		sent := []string{"X_Forwarded_User", "X_Forwarded-User", "X-Forwarded_User", "X-Forwarded-User",
			"Remote-User", "Remote_User", "X_WEBAUTH_USER", "SSL_Client_Verify", "X_Auth_Request_Email",
			"X_Forwarded_For", "X_Real_IP", "X-Original-URL",
			"X-Org-Slug", "X-Org-ID", "X_Org_ID"}
		for _, h := range sent {
			if !slices.Contains(removed, h) {
				t.Errorf("%s: %s reaches the application", name, h)
			}
			built := http.Header{h: {"x"}}
			if deleteProxyOwnedHeaders(built); len(built) != 0 {
				t.Errorf("the built-in proxy keeps %s", h)
			}
		}
		// The edge writes these itself; removing them would leave the
		// application without its client's address and scheme.
		for _, h := range edgeHopHeaders {
			if slices.Contains(removed, h) {
				t.Errorf("%s: the edge's own %s is removed", name, h)
			}
		}
		for _, h := range removed {
			if slices.Contains([]string{"cookie", "authorization", "host"}, strings.ToLower(h)) {
				t.Errorf("%s: %s is removed", name, h)
			}
		}
		if len(removed) > 400 {
			t.Errorf("%s: %d names", name, len(removed))
		}
	}
}
