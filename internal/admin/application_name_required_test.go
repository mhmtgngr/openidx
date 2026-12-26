package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// No organization on the request, so a body that passes the name check answers
// something other than 400.
func TestAnApplicationNeedsAName(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &Service{logger: zap.NewNop()}
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		body    string
		refused bool
	}{
		{"create, empty body", svc.handleCreateApplication, `{}`, true},
		{"create, blank", svc.handleCreateApplication, `{"name":"  "}`, true},
		{"create, named", svc.handleCreateApplication, `{"name":"Wiki"}`, false},
		{"update, blank", svc.handleUpdateApplication, `{"name":""}`, true},
		{"update, name left out", svc.handleUpdateApplication, `{"enabled":false}`, false},
		{"update, renamed", svc.handleUpdateApplication, `{"name":"Wiki"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.POST("/x/:id", tc.handler)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/x/1", strings.NewReader(tc.body)))
			if got := w.Code == 400; got != tc.refused {
				t.Errorf("%s answered %d %s", tc.body, w.Code, w.Body)
			}
		})
	}
}
