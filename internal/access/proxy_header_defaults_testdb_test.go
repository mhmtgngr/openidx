package access

import (
	"net/http"
	"testing"
)

// On an application host, the proxy adds HSTS over HTTPS and the framing and
// nosniff headers the application did not send, and the route's two switches
// turn the last two off. The route is read from the database for each request,
// so the switch is tested through the stored column.
func TestAnApplicationHostCarriesTheHeadersTheProxyAddsUnlessTheRouteSwitchesThemOff(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, id := p.appHostRoute(t, "header-switch", up.srv.URL, false)
	secure := map[string]string{"X-Forwarded-Proto": "https"}

	headers := func(why string, header map[string]string, wantHSTS, wantFrame, wantNosniff bool) {
		t.Helper()
		resp, body := p.appRequest(t, http.MethodGet, host, "/page", header)
		if resp.StatusCode != http.StatusOK || body != "upstream-ok" {
			t.Fatalf("%s: %d %q, want the application's answer", why, resp.StatusCode, body)
		}
		if got := resp.Header.Get("Strict-Transport-Security"); (got == "max-age=31536000") != wantHSTS {
			t.Errorf("%s: Strict-Transport-Security %q", why, got)
		}
		if got := resp.Header.Values("Content-Security-Policy"); (len(got) == 1 && got[0] == frameAncestorsCSP) != wantFrame {
			t.Errorf("%s: Content-Security-Policy %q", why, got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); (got == "nosniff") != wantNosniff {
			t.Errorf("%s: X-Content-Type-Options %q", why, got)
		}
	}

	headers("over HTTP, the route's defaults", nil, false, true, true)
	headers("over HTTPS from the trusted edge, the route's defaults", secure, true, true, true)

	p.exec(t, `UPDATE proxy_routes SET frame_ancestors_off = true, nosniff_off = true WHERE id = $1::uuid`, id)
	headers("both switched off, over HTTPS", secure, true, false, false)

	p.exec(t, `UPDATE proxy_routes SET nosniff_off = false WHERE id = $1::uuid`, id)
	headers("only nosniff back on", secure, true, false, true)
}
