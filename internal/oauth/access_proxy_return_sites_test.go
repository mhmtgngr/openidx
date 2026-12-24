package oauth

import (
	"os"
	"strings"
	"testing"
)

// The return-address rule of the access proxy's client (access_proxy_return.go)
// holds only where it is asked. This is the companion of
// TestEveryMintSiteCallsAssignmentGate: every place that issues a code, or
// shows the consent screen that leads to one, asks the rule first.
func TestEveryMintSiteAsksTheAccessProxyReturnRule(t *testing.T) {
	const rule = "!s.accessProxyReturnAllows("
	sites := []struct{ file, fn, call, before string }{
		{"service.go", "issueAuthorizationCode", rule, "s.CreateAuthorizationCode("},
		{"browser_session.go", "authorizeFromBrowserSession", rule, "s.CreateAuthorizationCode("},
		{"browser_session.go", "handleLoginResume", rule, "s.beginConsent("},
		{"service.go", "handleAuthorizeConsent", rule, "s.CreateAuthorizationCode("},
		{"service.go", "handleAuthorizeConsentV2", "!s.accessProxyConsentAllows(", "s.authorizeHandler.IssueAuthorizationCode("},
		{"sso_federation.go", "handleCallback", rule, "s.CreateAuthorizationCode("},
		{"handlers_passwordless.go", "handleMagicLinkVerify", rule, "s.CreateAuthorizationCode("},
	}

	listed := map[string]bool{}
	for _, site := range sites {
		listed[site.fn] = true
		t.Run(site.fn, func(t *testing.T) {
			src, err := os.ReadFile(site.file)
			if err != nil {
				t.Fatalf("read %s: %v", site.file, err)
			}
			_, fn, ok := strings.Cut(string(src), "func (s *Service) "+site.fn+"(")
			if ok {
				fn, _, ok = strings.Cut(fn, "\n}\n")
			}
			if !ok {
				t.Fatalf("%s not found in %s", site.fn, site.file)
			}
			before := strings.Index(fn, site.before)
			if before < 0 {
				t.Fatalf("%s no longer calls %s", site.fn, site.before)
			}
			if at := strings.Index(fn, site.call); at < 0 || at > before {
				t.Errorf("%s must ask %s...) before %s...)", site.fn, site.call, site.before)
			}
		})
	}

	// TestNoUngatedMintSite makes a new mint site declare itself there; a gated
	// one must be listed here too.
	for name, disposition := range mintSiteDisposition {
		if disposition == "gated" && !listed[name] {
			t.Errorf("%s issues codes but is not checked for the access proxy's return-address rule", name)
		}
	}
}
