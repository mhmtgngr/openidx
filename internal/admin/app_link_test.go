package admin

import "testing"

func TestSafeAppLink(t *testing.T) {
	for link, want := range map[string]bool{
		"": true, "https://app.example.com/x?y=a:b": true, "HTTP://app.example.com": true,
		"app.example.com": true, "app.example.com:8443/x": true, "localhost:3000": true, "/path:1": true,
		"javascript:alert(1)": false, " JavaScript:alert(1)": false, "java\nscript:alert(1)": false,
		"javascript:1/alert(1)": false, "data:text/html,x": false, "https://": false,
	} {
		if got := safeAppLink(link); got != want {
			t.Errorf("safeAppLink(%q) = %v, want %v", link, got, want)
		}
	}
}
