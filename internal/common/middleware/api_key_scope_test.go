package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAnAPIKeyReachesOnlyWhatItsScopesName(t *testing.T) {
	gin.SetMode(gin.TestMode)
	status := func(scopes []string, method, path string) int {
		r := gin.New()
		auth := AuthWithAPIKey("http://127.0.0.1:0/jwks", &fakeAPIKeyValidator{info: &APIKeyInfo{KeyID: "k", ServiceAccountID: "sa", OrgID: "o", Scopes: scopes}})
		ok := func(c *gin.Context) { c.Status(http.StatusOK) }
		for _, p := range []string{"/api/v1/users", "/api/v1/users/:id", "/api/v1/user-imports", "/api/v1/audit-log", "/api/v1/access/routes"} {
			r.Handle(method, p, auth, ok)
		}
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer oidx_k")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for _, tc := range []struct {
		name         string
		scopes       []string
		method, path string
		want         int
	}{
		{"no scopes", nil, "DELETE", "/api/v1/users/1", 200},
		{"what rotation used to write", []string{"service_account"}, "DELETE", "/api/v1/users/1", 200},
		{"read reads", []string{"read:users"}, "GET", "/api/v1/users/1", 200},
		{"read does not write", []string{"read:users"}, "POST", "/api/v1/users", 403},
		{"write does not read", []string{"write:users"}, "GET", "/api/v1/users", 403},
		{"write writes", []string{"write:users"}, "DELETE", "/api/v1/users/1", 200},
		{"another resource", []string{"read:groups"}, "GET", "/api/v1/users", 403},
		{"a resource whose name starts the same", []string{"read:user"}, "GET", "/api/v1/user-imports", 403},
		{"the audit log under its scope name", []string{"read:audit"}, "GET", "/api/v1/audit-log", 200},
		{"the access API", []string{"read:access"}, "GET", "/api/v1/access/routes", 200},
		{"a scope that names nothing", []string{"read"}, "GET", "/api/v1/users", 403},
		{"the old marker beside a scope", []string{"service_account", "read:groups"}, "GET", "/api/v1/users", 403},
	} {
		if got := status(tc.scopes, tc.method, tc.path); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestValidAPIKeyScope(t *testing.T) {
	for scope, want := range map[string]bool{
		"read:users": true, "write:audit-log": true,
		"": false, "users": false, "admin:users": false, "read:": false, "read:*": false, "read:Users": false, "read:users ": false, "service_account": false,
	} {
		if got := ValidAPIKeyScope(scope); got != want {
			t.Errorf("ValidAPIKeyScope(%q) = %v", scope, got)
		}
	}
}
