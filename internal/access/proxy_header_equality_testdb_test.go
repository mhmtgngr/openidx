package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
)

// RESPONSE HEADERS EQUAL DIRECT ACCESS, APART FROM THE LISTED EXCEPTIONS
// (design slice 3c, acceptance line A2).
//
// Each answer is fetched twice, directly from the application and through the
// application-host chain. The expected proxied headers are the direct ones with
// the exceptions written into them one by one; anything else that differs fails.
// The exceptions:
//
//   - the four headers the proxy may touch: Set-Cookie (a cookie with one of
//     the proxy's names is dropped, a Domain wider than the application's host
//     is removed), Content-Security-Policy (frame-ancestors 'self' added when
//     the application named no framing policy; the route's frame_ancestors_off
//     stops that), X-Content-Type-Options (added when the application sent
//     none; nosniff_off stops that) and Strict-Transport-Security (over HTTPS
//     the proxy's value replaces the application's);
//   - hop-by-hop headers;
//   - Date, when the application sent none;
//   - framing (Content-Length, Transfer-Encoding);
//   - the capitalisation of header names (compared canonically here).
//
// The last listed exception, the proxy's own clear-cookie, is written when a
// session is ended and is not part of these answers.

// headerAnswer writes the application's answer for one path of the test.
func headerAnswer(appHost string, w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if r.URL.Path == "/bare" { // no Date, no Content-Type, nothing else
		h["Date"], h["Content-Type"] = nil, nil
		_, _ = io.WriteString(w, "<html>not to be sniffed</html>")
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "private, max-age=60")
	h.Add("Cache-Control", "no-transform")
	h.Set("ETag", `W/"v1"`)
	h.Add("Vary", "Accept")
	h.Add("Vary", "Accept-Language, X-Tenant")
	h.Set("Content-Disposition", `attachment; filename="pay, 2026.csv"`)
	h["x-mixed-CASE"] = []string{"Value With Case"}
	h.Add("X-Repeated", "one")
	h.Add("X-Repeated", "two")
	h.Add("X-Repeated", "one")
	h["X-Empty"] = []string{""}
	h.Set("Access-Control-Allow-Origin", "https://partner.example.test")
	h.Set("Referrer-Policy", "unsafe-url")
	// The application's own session cookies, then the two lines the proxy
	// changes: one under its own cookie's name, one wider than the host.
	for _, line := range []string{
		"a=1; Path=/; HttpOnly; Secure; SameSite=Strict",
		"b=2; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Max-Age=3600; SameSite=None; Secure; Partitioned",
		"c=3; Domain=" + appHost + "; Path=/reports",
		hostSessionName + "=planted; Path=/; Secure",
		"d=4; Domain=.example.test; Path=/; Secure",
	} {
		h.Add("Set-Cookie", line)
	}
	// Hop-by-hop.
	h.Set("Connection", "X-Per-Hop")
	h.Set("X-Per-Hop", "for this hop only")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Proxy-Authenticate", "Basic realm=hop")

	switch r.URL.Path {
	case "/silent":
		h.Set("Content-Security-Policy", "default-src 'self'")
	case "/framed":
		h.Add("Content-Security-Policy", "default-src 'self'; frame-ancestors https://portal.example.test")
		h.Set("Strict-Transport-Security", "max-age=60; includeSubDomains")
		h.Set("X-Content-Type-Options", "something-else")
	case "/xfo":
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=60")
	case "/redirect":
		h.Set("Location", "http://elsewhere.example.test/next?a=1&b=%2F")
		w.WriteHeader(http.StatusFound)
	}
	_, _ = io.WriteString(w, "body of "+r.URL.Path)
}

func headerNames(h http.Header) []string {
	names := make([]string, 0, len(h))
	for n := range h {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func TestResponseHeadersEqualDirectAccessApartFromTheExceptions(t *testing.T) {
	p := newProxyFlow(t)
	host := p.routeHost("fidelity")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headerAnswer(host, w, r)
	}))
	t.Cleanup(up.Close)
	_, cookie := p.signedInRoute(t, "fidelity", up.URL)

	fetch := func(t *testing.T, address, hostHeader string, header map[string]string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = hostHeader
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := p.client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", address, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, string(body)
	}

	for _, switches := range []struct {
		name                          string
		frameAncestorsOff, nosniffOff bool
	}{
		{"both added", false, false},
		{"frame_ancestors_off", true, false},
		{"nosniff_off", false, true},
		{"both off", true, true},
	} {
		if _, err := p.f.db.Pool.Exec(p.f.ctx,
			`UPDATE proxy_routes SET frame_ancestors_off = $2, nosniff_off = $3 WHERE from_url = $1`,
			"https://"+host, switches.frameAncestorsOff, switches.nosniffOff); err != nil {
			t.Fatalf("set the route's switches: %v", err)
		}
		for _, scheme := range []string{"https", "http"} {
			for _, path := range []string{"/silent", "/framed", "/xfo", "/redirect", "/bare"} {
				t.Run(switches.name+"/"+scheme+path, func(t *testing.T) {
					directStatus, direct, directBody := fetch(t, up.URL+path, host, nil)
					// The edge in front declares the scheme; it is a trusted hop.
					status, got, body := fetch(t, p.srv.URL+path, host,
						map[string]string{"Cookie": cookie, "X-Forwarded-Proto": scheme})
					if status != directStatus || body != directBody {
						t.Fatalf("status and body: %d %q, direct %d %q", status, body, directStatus, directBody)
					}

					want := direct.Clone()
					// Framing.
					want.Del("Content-Length")
					got.Del("Content-Length")
					// Hop-by-hop.
					if path != "/bare" {
						for _, n := range []string{"X-Per-Hop", "Keep-Alive", "Proxy-Authenticate"} {
							if direct.Get(n) == "" {
								t.Fatalf("the application did not send %s", n)
							}
							want.Del(n)
						}
						want.Del("Connection")
					}
					// Date, when the application sent none.
					if path == "/bare" {
						if direct.Get("Date") != "" || got.Get("Date") == "" {
							t.Errorf("Date: direct %q, proxied %q; want none and one", direct.Get("Date"), got.Get("Date"))
						}
						want["Date"] = got["Date"]
					} else {
						// Two answers a second apart differ in Date alone.
						want["Date"] = got["Date"]
					}
					// Set-Cookie: the proxy's own name dropped, the wide Domain
					// removed, every other line byte for byte and in order.
					if path != "/bare" {
						lines := direct.Values("Set-Cookie")
						if len(lines) != 5 {
							t.Fatalf("the application sent %d cookies", len(lines))
						}
						want["Set-Cookie"] = []string{lines[0], lines[1], lines[2], "d=4; Path=/; Secure"}
					}
					// Content-Security-Policy: added where no framing policy is named.
					if !switches.frameAncestorsOff && (path == "/silent" || path == "/redirect" || path == "/bare") {
						want.Add("Content-Security-Policy", "frame-ancestors 'self'")
					}
					// X-Content-Type-Options: added where the application sent none.
					if !switches.nosniffOff && direct.Get("X-Content-Type-Options") == "" {
						want.Set("X-Content-Type-Options", "nosniff")
					}
					// Strict-Transport-Security: the proxy's value over HTTPS,
					// the application's own, or none, otherwise.
					if scheme == "https" {
						want.Set("Strict-Transport-Security", "max-age=31536000")
					}

					if !reflect.DeepEqual(got, want) {
						for _, n := range headerNames(want) {
							if !reflect.DeepEqual(got[n], want[n]) {
								t.Errorf("%s: proxied %q, want %q", n, got[n], want[n])
							}
						}
						for _, n := range headerNames(got) {
							if _, ok := want[n]; !ok {
								t.Errorf("%s: the proxy added %q", n, got[n])
							}
						}
					}
				})
			}
		}
	}
}
