package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/middleware"
)

// The code exchange says which service it comes from, and follows no redirect:
// it carries the code, its verifier and the internal service token.
func TestTheCodeExchangeCarriesTheInternalToken(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	redirect := false
	var token, verifier string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
			return
		}
		token, verifier = r.Header.Get(middleware.InternalTokenHeader), r.FormValue("code_verifier")
		_, _ = w.Write([]byte(`{"access_token":"a"}`))
	}))
	defer idp.Close()
	for _, configured := range []string{"internal", ""} {
		s := &Service{config: &config.Config{InternalServiceToken: configured}, logger: zap.NewNop(), oauthInternalURL: idp.URL}
		resp, err := s.exchangeCode(context.Background(), "code", "verifier", "https://app.example.com/access/.auth/callback")
		if err != nil || resp.AccessToken != "a" {
			t.Fatalf("exchange: %+v, %v", resp, err)
		}
		if token != configured || verifier != "verifier" {
			t.Errorf("configured %q: sent token %q, verifier %q", configured, token, verifier)
		}
	}
	redirect = true
	s := &Service{config: &config.Config{InternalServiceToken: "internal"}, logger: zap.NewNop(), oauthInternalURL: idp.URL}
	if _, err := s.exchangeCode(context.Background(), "code", "verifier", "https://app.example.com/"); err == nil || elsewhere != 0 {
		t.Errorf("a redirect was followed: err %v, calls elsewhere %d", err, elsewhere)
	}
}
