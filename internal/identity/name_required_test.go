package identity

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// The service has no database and the request no organization, so a body that
// passes the name check answers something other than 400.
func TestUsersRolesAndGroupsNeedAName(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := NewService(nil, nil, nil, zap.NewNop())
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		valid   string
		blank   string
	}{
		{"create user", svc.handleCreateUser, `{"userName":"ada"}`, `{"userName":" "}`},
		{"update user", svc.handleUpdateUser, `{"userName":"ada"}`, `{"enabled":true}`},
		{"create role", svc.handleCreateRole, `{"name":"auditor"}`, `{"name":""}`},
		{"update role", svc.handleUpdateRole, `{"name":"auditor"}`, `{"description":"x"}`},
		{"create group", svc.handleCreateGroup, `{"displayName":"ops"}`, `{"displayName":" "}`},
		{"update group", svc.handleUpdateGroup, `{"displayName":"ops"}`, `{"description":"x"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := func(body string) *httptest.ResponseRecorder {
				r := gin.New()
				r.POST("/x/:id", tc.handler)
				w := httptest.NewRecorder()
				r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/x/1", strings.NewReader(body)))
				return w
			}
			for _, body := range []string{`{}`, tc.blank} {
				if w := call(body); w.Code != 400 || !strings.Contains(w.Body.String(), "name_required") {
					t.Errorf("%s answered %d %s, want 400 name_required", body, w.Code, w.Body)
				}
			}
			if w := call(tc.valid); w.Code == 400 {
				t.Errorf("%s was refused: %s", tc.valid, w.Body)
			}
		})
	}
}
