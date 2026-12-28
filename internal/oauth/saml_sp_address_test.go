package oauth

import (
	"context"
	"errors"
	"testing"
)

// The assertion is posted to acs_url by a form on this server's own page, so
// an address with another scheme would run as script there.
func TestAServiceProvidersAddressIsAWebAddress(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://sp.example.test/acs": true,
		"http://localhost:8080/acs":   true,
		"HTTPS://sp.example.test/acs": true,
		"javascript:alert(1)":         false,
		"data:text/html,x":            false,
		"java\nscript:alert(1)":       false,
		"//sp.example.test/acs":       false,
		"https:///acs":                false,
		"":                            false,
	} {
		if got := webAddress(raw); got != want {
			t.Errorf("webAddress(%q) = %v, want %v", raw, got, want)
		}
	}
	bad := "javascript:alert(1)"
	s := &Service{}
	for name, req := range map[string]*CreateSAMLServiceProviderRequest{
		"acs": {ACSURL: bad},
		"slo": {ACSURL: "https://sp.example.test/acs", SLOURL: bad},
	} {
		if _, err := s.createSAMLServiceProvider(context.Background(), req); !errors.Is(err, errSPAddress) {
			t.Errorf("create with a bad %s: %v", name, err)
		}
	}
	for name, req := range map[string]*UpdateSAMLServiceProviderRequest{
		"acs": {ACSURL: &bad}, "slo": {SLOURL: &bad},
	} {
		if _, err := s.updateSAMLServiceProvider(context.Background(), "id", req); !errors.Is(err, errSPAddress) {
			t.Errorf("update with a bad %s: %v", name, err)
		}
	}
}
