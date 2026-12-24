package oauth

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A request whose client is unknown, or whose redirect_uri is not one of the
// client's, is answered on the response and never sent to that address; an
// error of a request whose address is the client's still goes to the client.
func TestAuthorizeV2AnswersARefusedClientOrAddressItself(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc, _ := ssoSetupDB(t)

	for name, change := range map[string]url.Values{
		"an address that is not the client's": {"redirect_uri": {"https://elsewhere.example.test/cb"}},
		"an unknown client":                   {"client_id": {"no-such-client"}},
		"an unknown client and its address":   {"client_id": {"no-such-client"}, "redirect_uri": {"https://elsewhere.example.test/cb"}},
	} {
		// prompt=none is the request that answers with a redirect and no page.
		change["prompt"] = []string{"none"}
		w := v2Authorize(t, svc, "", change)
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d Location %q, want 400 answered here", name, w.Code, w.Header().Get("Location"))
		}
	}

	w := v2Authorize(t, svc, "", url.Values{"prompt": {"none"}})
	if loc := w.Header().Get("Location"); w.Code != http.StatusFound || !strings.HasPrefix(loc, ssoTestRedirect+"?") || !strings.Contains(loc, "error=login_required") {
		t.Errorf("the client's own address: %d Location %q, want login_required sent to it", w.Code, loc)
	}
}

// The federated sign-in (idp_hint) of a request that carries its own client
// and return address leaves for the provider only when the address is the
// client's: the callback sends the code to the address the request named.
func TestSSOAuthorizeRefusesAReturnAddressThatIsNotTheClients(t *testing.T) {
	x := newExternalHarness(t)
	request := func(change url.Values) (int, string) {
		q := url.Values{
			"response_type": {"code"}, "client_id": {"admin-console"},
			"redirect_uri": {"http://localhost:3000/login"}, "scope": {"openid"}, "state": {"st-sso"},
			"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
			"idp_hint": {x.idp},
		}
		for k, v := range change {
			q[k] = v
		}
		w := x.get("/oauth/authorize?" + q.Encode())
		return w.Code, w.Header().Get("Location")
	}

	for name, change := range map[string]url.Values{
		"an address that is not the client's": {"redirect_uri": {"https://elsewhere.example.test/cb"}},
		"a longer spelling of the address":    {"redirect_uri": {"http://localhost:3000/login/../cb"}},
		"no address":                          {"redirect_uri": {""}},
		"an unknown client":                   {"client_id": {"no-such-client"}},
	} {
		if code, loc := request(change); code != http.StatusBadRequest || loc != "" {
			t.Errorf("%s: %d Location %q, want 400 answered here", name, code, loc)
		}
	}

	if code, loc := request(nil); code != http.StatusFound || !strings.HasPrefix(loc, x.provider.srv.URL) {
		t.Errorf("the client's own address: %d Location %q, want the provider", code, loc)
	}
}
