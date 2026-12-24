package oauth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// Without an organization the application cannot be looked up, so whether
// assignment binds is unknown: where it is enforced no code is issued, and in
// report mode, where the gate decides nothing yet, the sign-in goes on.
func TestTheAssignmentGateWithoutAnOrganization(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name     string
		enforce  bool
		clientID string
		allowed  bool
	}{
		{"enforced", true, "some-app", false},
		{"report mode", false, "some-app", true},
		{"no client", true, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{logger: zap.NewNop(), config: &config.Config{AccessAssignmentEnforce: tc.enforce}}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil)

			if got := s.assignmentGateAllows(c, tc.clientID, "user-1"); got != tc.allowed {
				t.Fatalf("allowed = %v, want %v", got, tc.allowed)
			}
			if !tc.allowed && w.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503", w.Code)
			}
			if tc.allowed && w.Body.Len() != 0 {
				t.Errorf("an allowed sign-in was answered: %s", w.Body)
			}
		})
	}
}
