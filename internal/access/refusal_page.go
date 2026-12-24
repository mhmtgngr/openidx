package access

// THE PAGE A PERSON SEES WHEN THE PROXY REFUSES THEM.
//
// The proxy's refusals are JSON, which is what a script reads and what a person
// loading a page was shown too. A navigation (isNavigation, app_hosts.go) now
// gets a small page with the same status; every other request gets the JSON it
// got before. The page says no more than the JSON does: no upstream, no policy
// name, no roles, no identifiers.
//
// It is the proxy's own answer, so it carries its own policy, not the header
// rules for an application's answers, and it loads nothing and runs no script.
// Forward-auth is the edge's question rather than a page load and keeps its
// JSON.

import (
	"bytes"
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// refusalKind is what happened, as far as the page says it.
type refusalKind int

const (
	refusedNotAssigned refusalKind = iota
	refusedNoApplication
	refusedAccess // roles, groups, policy, posture, country, risk
	refusedUnchecked
	refusedOtherSite
	refusedNeedsReason
	refusedSessionEnded
	refusalKinds
)

// refusalPageCSP admits the page's own style and posting to its own host.
const refusalPageCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// refusalWords is the page's text in one language; kinds holds the title and
// the sentence of each refusalKind.
type refusalWords struct {
	ask, signOut, signIn string
	stepUp               [2]string
	kinds                [refusalKinds][2]string
}

var refusalTexts = map[string]refusalWords{
	"en": {
		ask:     "Ask your administrator for access.",
		signOut: "Sign out",
		signIn:  "Sign in again",
		stepUp:  [2]string{"Verification needed", "This application asks for further verification, such as a trusted device or a new second factor."},
		kinds: [refusalKinds][2]string{
			refusedNotAssigned:   {"No access", "You are not assigned to this application."},
			refusedNoApplication: {"No access", "This application has no access rule, so nobody can open it."},
			refusedAccess:        {"No access", "Your access to this application was refused by its access rules."},
			refusedUnchecked:     {"Request refused", "Your access could not be checked, so the request was refused."},
			refusedOtherSite:     {"Request blocked", "This request came from another site, so it was not passed to the application."},
			refusedNeedsReason:   {"Reason needed", "This application asks why you are opening it. Open it again from its start page."},
			refusedSessionEnded:  {"Signed out", "Your access has ended, so you have been signed out of this application."},
		},
	},
	"tr": {
		ask:     "Erişim için yöneticinize başvurun.",
		signOut: "Oturumu kapat",
		signIn:  "Yeniden oturum aç",
		stepUp:  [2]string{"Doğrulama gerekiyor", "Bu uygulama, güvenilen bir cihaz veya yeni bir ikinci faktör gibi ek doğrulama istiyor."},
		kinds: [refusalKinds][2]string{
			refusedNotAssigned:   {"Erişim yok", "Bu uygulamaya atanmamışsınız."},
			refusedNoApplication: {"Erişim yok", "Bu uygulamanın erişim kuralı olmadığı için kimse açamıyor."},
			refusedAccess:        {"Erişim yok", "Bu uygulamaya erişiminiz, erişim kuralları gereği reddedildi."},
			refusedUnchecked:     {"İstek reddedildi", "Erişiminiz denetlenemediği için istek reddedildi."},
			refusedOtherSite:     {"İstek engellendi", "Bu istek başka bir siteden geldiği için uygulamaya iletilmedi."},
			refusedNeedsReason:   {"Gerekçe gerekiyor", "Bu uygulama neden açtığınızı soruyor. Uygulamayı başlangıç sayfasından yeniden açın."},
			refusedSessionEnded:  {"Oturum kapatıldı", "Erişiminiz sona erdiği için bu uygulamadaki oturumunuz kapatıldı."},
		},
	},
}

type refusalPageData struct {
	Lang, Title, Sentence, Ask, Action, SignIn string
}

var refusalPageTemplate = template.Must(template.New("refusal").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
body{font-family:system-ui,sans-serif;background:#fff;color:#1a1a1a;margin:0;line-height:1.5}
main{max-width:32rem;margin:15vh auto;padding:0 1.25rem}
h1{font-size:1.5rem}
a,button{display:inline-block;font:inherit;font-weight:600;padding:.6rem 1.2rem;border:0;border-radius:6px;background:#1d4ed8;color:#fff;text-decoration:none;cursor:pointer}
</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
<p>{{.Sentence}}</p>
<p>{{.Ask}}</p>
{{if .SignIn}}<p><a href="{{.SignIn}}">{{.Action}}</a></p>
{{else}}<form method="post" action="/access/.auth/logout"><button type="submit">{{.Action}}</button></form>
{{end}}</main>
</body>
</html>
`))

// refuse answers a refusal: the page for a navigation, body as JSON for
// everything else.
func (s *Service) refuse(c *gin.Context, status int, kind refusalKind, body gin.H) {
	c.Abort()
	if strings.HasSuffix(c.FullPath(), "/auth/decide") || !isNavigation(c.Request) {
		c.JSON(status, body)
		return
	}
	lang := refusalLanguage(c.Request.Header.Get("Accept-Language"))
	words := refusalTexts[lang]
	text := words.kinds[kind]
	if kind == refusedAccess && c.Writer.Header().Get("X-Step-Up-Required") != "" {
		text = words.stepUp
	}
	data := refusalPageData{Lang: lang, Title: text[0], Sentence: text[1], Ask: words.ask, Action: words.signOut}
	if kind == refusedSessionEnded {
		// The proxy's own paths are not where the person was going.
		target := c.Request.URL.RequestURI()
		if strings.HasPrefix(c.Request.URL.Path, reservedPrefix) {
			target = "/"
		}
		route, _ := c.Request.Context().Value(applicationRouteKey{}).(*ProxyRoute)
		data.SignIn, data.Action = signInAddress(route, target), words.signIn
	}
	var page bytes.Buffer
	if err := refusalPageTemplate.Execute(&page, data); err != nil {
		if s.logger != nil {
			s.logger.Error("the refusal page could not be rendered", zap.Error(err))
		}
		c.JSON(status, body)
		return
	}
	c.Header("Content-Security-Policy", refusalPageCSP)
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	// same-origin, so the sign-out form's POST carries the page's own Origin.
	c.Header("Referrer-Policy", "same-origin")
	c.Data(status, "text/html; charset=utf-8", page.Bytes())
}

// signInAddress is where a browser goes to sign in and come back to requestURI
// on the same host. A route bound to an identity provider signs in through it:
// handleLogin turns idp into OpenIDX's idp_hint (B1.5). What it may come back
// to is judged at sign-in (redirect_target.go).
func signInAddress(route *ProxyRoute, requestURI string) string {
	address := "/access/.auth/login?redirect_url=" + url.QueryEscape(requestURI)
	if route != nil && route.IDPId != "" {
		address += "&idp=" + url.QueryEscape(route.IDPId)
	}
	return address
}

// refusalLanguage is "tr" when Accept-Language prefers Turkish to English, and
// "en" otherwise.
func refusalLanguage(header string) string {
	best := map[string]float64{}
	for _, part := range strings.Split(header, ",") {
		tag, params, _ := strings.Cut(part, ";")
		primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			parsed, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			q = parsed
		}
		if q > best[primary] {
			best[primary] = q
		}
	}
	if best["tr"] > best["en"] {
		return "tr"
	}
	return "en"
}
