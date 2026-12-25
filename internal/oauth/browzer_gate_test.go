package oauth

import "testing"

func TestBrowZerRedirectHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://PSM.acme.example/":            "psm.acme.example",
		"https://psm.acme.example:8443/cb?x=1": "psm.acme.example",
		"openidx://oauth-callback":             "oauth-callback",
		"":                                     "",
		"not a url":                            "",
		"/relative/path":                       "",
	} {
		if got := browzerRedirectHost(in); got != want {
			t.Errorf("browzerRedirectHost(%q) = %q, want %q", in, got, want)
		}
	}
}
