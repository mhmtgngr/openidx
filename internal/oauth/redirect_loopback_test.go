package oauth

import "testing"

// RFC 8252 §7.3: a public client's loopback address registered without a port
// accepts any port, and nothing else about the match loosens.
func TestLoopbackRedirectAcceptsAnyPort(t *testing.T) {
	public := &OAuthClient{Type: "public", RedirectURIs: []string{"http://127.0.0.1/callback", "http://[::1]/callback"}}
	fixed := &OAuthClient{Type: "public", RedirectURIs: []string{"http://127.0.0.1:47600/callback", "http://localhost/callback", "https://app.example.com/callback"}}
	confidential := &OAuthClient{Type: "confidential", ClientSecret: "s", RedirectURIs: []string{"http://127.0.0.1/callback"}}

	for _, tc := range []struct {
		client *OAuthClient
		uri    string
		want   bool
	}{
		{public, "http://127.0.0.1/callback", true},
		{public, "http://127.0.0.1:1/callback", true},
		{public, "http://127.0.0.1:65535/callback", true},
		{public, "http://[::1]:50000/callback", true},
		{public, "http://127.0.0.1:65536/callback", false},
		{public, "http://127.0.0.1:0/callback", false},
		{public, "http://127.0.0.1:080/callback", false},
		{public, "http://127.0.0.1:+80/callback", false},
		{public, "http://127.0.0.1:/callback", false},
		{public, "http://127.0.0.1:5000/other", false},
		{public, "http://127.0.0.1:5000/callback?x=1", false},
		{public, "http://127.0.0.1:5000/x/callback", false},
		{public, "http://127.0.0.1:5000@evil.example.com/callback", false},
		{public, "http://127.0.0.1:80@evil.example.com:90/callback", false},
		{public, "http://127.0.0.1.example.com:5000/callback", false},
		{public, "https://127.0.0.1:5000/callback", false},
		{public, "http://localhost:5000/callback", false},
		{fixed, "http://127.0.0.1:47600/callback", true},
		{fixed, "http://127.0.0.1:47601/callback", false},
		{fixed, "http://localhost:5000/callback", false},
		{fixed, "https://app.example.com:444/callback", false},
		{confidential, "http://127.0.0.1/callback", true},
		{confidential, "http://127.0.0.1:5000/callback", false},
	} {
		if got := redirectRegistered(tc.client, tc.uri); got != tc.want {
			t.Errorf("redirectRegistered(%v, %q) = %v, want %v", tc.client.RedirectURIs, tc.uri, got, tc.want)
		}
	}
}
