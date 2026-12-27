package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// A governance service that redirects or hangs refuses the request: the token
// goes nowhere else, and the visitor does not wait for ever.
func TestThePolicyCheckIsBounded(t *testing.T) {
	gin.SetMode(gin.TestMode)
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere++
		_, _ = w.Write([]byte(`{"allowed":true}`))
	}))
	defer other.Close()
	release := make(chan struct{})
	governance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/moved/") {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
			return
		}
		<-release
	}))
	defer governance.Close()
	defer close(release)
	saved := *internalCallClient
	defer func() { *internalCallClient = saved }()
	internalCallClient.Timeout = 200 * time.Millisecond

	s := &Service{logger: zap.NewNop(), governanceURL: governance.URL, config: &config.Config{InternalServiceToken: "t"}}
	for _, policy := range []string{"moved", "hangs"} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		if ok, err := s.evaluatePolicies(c, &ProxyRoute{PolicyIDs: []string{policy}}, &ProxySession{UserID: "u"}); ok || err == nil {
			t.Errorf("governance %s: allowed=%v err=%v, want refused with an error", policy, ok, err)
		}
	}
	if elsewhere != 0 {
		t.Error("the internal token followed a redirect")
	}
}
