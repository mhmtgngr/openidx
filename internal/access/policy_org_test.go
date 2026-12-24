package access

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// The policy check names the route's organization, and names none for a route
// that carries none.
func TestThePolicyCheckNamesTheRoutesOrganization(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var sent []string
	governance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Values("X-Org-ID")
		_, _ = w.Write([]byte(`{"allowed":true}`))
	}))
	defer governance.Close()
	s := &Service{logger: zap.NewNop(), governanceURL: governance.URL, config: &config.Config{InternalServiceToken: "t"}}

	for _, org := range []string{"org-1", ""} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		// What the visitor sent is not what governance is told.
		c.Request.Header.Set("X-Org-ID", "org-of-the-visitor")
		ok, err := s.evaluatePolicies(c, &ProxyRoute{OrgID: org, PolicyIDs: []string{"p1"}}, &ProxySession{UserID: "u"})
		if err != nil || !ok {
			t.Fatalf("org %q: %v %v", org, ok, err)
		}
		if want := org != ""; (len(sent) == 1) != want || (want && sent[0] != org) {
			t.Errorf("org %q: governance was sent %v", org, sent)
		}
	}
}
