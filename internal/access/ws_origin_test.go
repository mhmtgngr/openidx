package access

import (
	"net/http/httptest"
	"testing"
)

func TestWebSocketOriginIsThisSiteOrAConfiguredOne(t *testing.T) {
	check := webSocketOrigin([]string{"https://console.example.test"})
	for _, tc := range []struct {
		origin, host, forwarded string
		want                    bool
	}{
		{"", "idp.example.test", "", true},
		{"https://idp.example.test", "idp.example.test", "", true},
		{"http://localhost:3000", "localhost", "", true},
		{"https://idp.example.test", "access-service:8007", "idp.example.test", true},
		{"https://console.example.test", "idp.example.test", "", true},
		{"https://evil.example.test", "idp.example.test", "", false},
		{"https://idp.example.test.evil.test", "idp.example.test", "", false},
		{"null", "idp.example.test", "", false},
	} {
		r := httptest.NewRequest("GET", "/ws", nil)
		r.Host = tc.host
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-Host", tc.forwarded)
		}
		if got := check(r); got != tc.want {
			t.Errorf("origin %q on %q (%q) = %v, want %v", tc.origin, tc.host, tc.forwarded, got, tc.want)
		}
	}
}
