package gatecookie

import "testing"

func TestNamesCarryTheHostPrefixOnlyOverTLS(t *testing.T) {
	for _, tc := range []struct{ got, want string }{
		{ProxySession(true), "__Host-_openidx_proxy_session"},
		{ProxySession(false), "_openidx_proxy_session"},
		{ProxyLogin(true), "__Host-_openidx_proxy_login"},
		{ProxyLogin(false), "_openidx_proxy_login"},
		{SSO(true), "__Host-openidx_sso"},
		{SSO(false), "openidx_sso"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

func TestIsGateKnowsEveryFormAndNoApplicationCookie(t *testing.T) {
	for _, name := range []string{ProxySession(true), ProxySession(false), ProxyLogin(true), ProxyLogin(false),
		SSO(true), SSO(false), ConsoleRefresh(true), ConsoleRefresh(false), " __host-OpenIDX_SSO "} {
		if !IsGate(name) {
			t.Errorf("IsGate(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "session", "openidx_session", "openidx_sso2", "app_openidx_sso",
		"__Secure-openidx_sso", "_openidx_mfa_session", HostPrefix, HostPrefix + HostPrefix + "openidx_sso"} {
		if IsGate(name) {
			t.Errorf("IsGate(%q) = true, want false", name)
		}
	}
}
