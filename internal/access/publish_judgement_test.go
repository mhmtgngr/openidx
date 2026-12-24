package access

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/netutil"
)

// A judgement that did not succeed never lets the address through, whatever
// kind of failure it was.
func TestAnAddressThatCouldNotBeJudgedIsNotSaved(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name    string
		err     error
		refused bool
		status  int
	}{
		{"a judged address passes", nil, false, 0},
		{"a refusal the guard named is 400", &netutil.DestinationError{Host: "db.internal", Reason: "is a platform address"}, true, http.StatusBadRequest},
		{"any other failure is 503 and still refused", errors.New("resolver exploded"), true, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			if got := refusedJudgement(c, "to_url", tc.err); got != tc.refused {
				t.Fatalf("refused = %v, want %v", got, tc.refused)
			}
			if !tc.refused {
				if rec.Body.Len() != 0 {
					t.Errorf("a passing judgement wrote an answer: %s", rec.Body.String())
				}
				return
			}
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
			if body := rec.Body.String(); !strings.Contains(body, `"code":"target_refused"`) || !strings.Contains(body, "to_url") {
				t.Errorf("the answer does not name the field and the code: %s", body)
			}
			if strings.Contains(rec.Body.String(), "exploded") {
				t.Errorf("the answer carries the internal failure text: %s", rec.Body.String())
			}
		})
	}
}
