package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// answerRefusal runs refuse for one request and returns what it wrote.
func answerRefusal(t *testing.T, uri string, header map[string]string, status int, kind refusalKind) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	if path, query, ok := strings.Cut(uri, "?"); ok {
		c.Request.URL.Path, c.Request.URL.RawQuery = path, query
	} else {
		c.Request.URL.Path = uri
	}
	for k, v := range header {
		c.Request.Header.Set(k, v)
	}
	(&Service{}).refuse(c, status, kind, gin.H{"error": "as before"})
	c.Writer.WriteHeaderNow()
	return w
}

var navigating = map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}

func TestARefusalPageIsOnlyForANavigation(t *testing.T) {
	w := answerRefusal(t, "/", navigating, http.StatusForbidden, refusedNotAssigned)
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("navigation: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	for name, want := range map[string]string{
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	body := w.Body.String()
	for _, want := range []string{`<html lang="en">`, "<main", "You are not assigned to this application.",
		"Ask your administrator for access.", `method="post" action="/access/.auth/logout?signed_out=page"`, "Sign out"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q: %s", want, body)
		}
	}
	for _, unwanted := range []string{"<script", "http://", "https://", "Sign in again", "as before"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the page carries %q", unwanted)
		}
	}

	for name, header := range map[string]map[string]string{
		"a fetch":                 {"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Accept": "text/html"},
		"an API client":           {"Accept": "application/json"},
		"a client naming no type": {},
	} {
		w := answerRefusal(t, "/", header, http.StatusForbidden, refusedNotAssigned)
		if w.Code != http.StatusForbidden || w.Body.String() != `{"error":"as before"}` ||
			w.Header().Get("Content-Type") != "application/json; charset=utf-8" || w.Header().Get("Cache-Control") != "" ||
			w.Header().Get("Content-Security-Policy") != "" {
			t.Errorf("%s: %d %v %q, want the JSON unchanged", name, w.Code, w.Header(), w.Body.String())
		}
	}
}

func TestARefusalPageSpeaksTheBrowsersLanguage(t *testing.T) {
	for accept, lang := range map[string]string{
		"":                        "en",
		"de-DE,de;q=0.9":          "en",
		"tr":                      "tr",
		"tr-TR,tr;q=0.9,en;q=0.8": "tr",
		"de,TR;q=0.5":             "tr",
		"en-US,en;q=0.9,tr;q=0.8": "en",
		"en;q=0.2, tr;q=0.7":      "tr",
		"tr;q=0, en":              "en",
		"tr;q=0":                  "en",
	} {
		h := map[string]string{"Sec-Fetch-Mode": "navigate", "Accept-Language": accept}
		body := answerRefusal(t, "/", h, http.StatusForbidden, refusedNotAssigned).Body.String()
		want := "You are not assigned to this application."
		if lang == "tr" {
			want = "Bu uygulamaya atanmamışsınız."
		}
		if !strings.Contains(body, `<html lang="`+lang+`">`) || !strings.Contains(body, want) {
			t.Errorf("Accept-Language %q: want %s: %s", accept, lang, body)
		}
	}
}

// Every kind has a title and a sentence in both languages.
func TestEveryRefusalHasItsWords(t *testing.T) {
	for kind := refusalKind(0); kind < refusalKinds; kind++ {
		for _, lang := range []string{"en", "tr"} {
			words := refusalTexts[lang]
			if words.kinds[kind][0] == "" || words.kinds[kind][1] == "" || words.ask == "" || words.signOut == "" || words.signIn == "" ||
				words.signedOut[0] == "" || words.signedOut[1] == "" || words.stillSignedIn == "" {
				t.Errorf("%s: kind %d lacks words", lang, kind)
			}
		}
	}
}

func TestTheSignInAgainLinkCarriesThePathAsked(t *testing.T) {
	body := answerRefusal(t, "/reports?x=1&y=2", navigating, http.StatusUnauthorized, refusedSessionEnded).Body.String()
	if !strings.Contains(body, `href="/access/.auth/login?redirect_url=%2Freports%3Fx%3D1%26y%3D2"`) {
		t.Errorf("no sign-in link back to the path asked: %s", body)
	}
	if strings.Contains(body, "<form") || strings.Contains(body, "Sign out") {
		t.Errorf("an ended session offers a sign-out: %s", body)
	}

	hostile := `/a"><script>alert(1)</script>?q="><img src=x onerror=alert(1)>`
	body = answerRefusal(t, hostile, navigating, http.StatusUnauthorized, refusedSessionEnded).Body.String()
	if strings.Contains(body, "<script") || strings.Contains(body, "<img") || strings.Contains(body, `a">`) {
		t.Errorf("a hostile path reaches the page unescaped: %s", body)
	}

	// The proxy's own paths are not where a person was going.
	body = answerRefusal(t, "/access/.auth/session", navigating, http.StatusUnauthorized, refusedSessionEnded).Body.String()
	if !strings.Contains(body, `href="/access/.auth/login?redirect_url=%2F"`) {
		t.Errorf("an ended session on a reserved path does not lead to the start page: %s", body)
	}
}
