package oauth

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Sign-out asks first when the request does not show that the person wants it
// (OpenID Connect RP-Initiated Logout 1.0, section 2: "the OP SHOULD ask").
//
// A link or an image on any site can send a browser to /oauth/logout, and the
// browser brings its session cookie along. An ID token of the person who is
// signed in shows that the request comes from an application of theirs, and a
// bearer token cannot be sent by another site. Without either, the person sees
// a page with a button; the button is a POST from this origin.
//
// hintUserID is the subject of a verified id_token_hint, or empty. A hint that
// names somebody else shows nothing about the person signed in here.
func (s *Service) logoutNeedsConfirmation(c *gin.Context, hintUserID string, hasBearer bool) bool {
	if hasBearer {
		return false
	}
	if c.Request.Method == http.MethodPost {
		switch c.GetHeader("Sec-Fetch-Site") {
		case "same-origin", "none", "":
			// Browsers that send no such header also withhold the session cookie,
			// which is SameSite=Lax, from another site's POST.
			return false
		}
	}
	token, err := c.Cookie(s.ssoCookieName())
	if err != nil || token == "" {
		return false
	}
	sess, usable, err := s.resolveBrowserSession(c.Request.Context(), token)
	if err != nil {
		return true
	}
	return usable && (hintUserID == "" || hintUserID != sess.UserID)
}

type logoutPageText struct{ Lang, Title, Question, Confirm, Stay, Done, Continue string }

var logoutPageTexts = map[string]logoutPageText{
	"en": {"en", "Sign out", "Do you want to sign out?", "Sign out", "Stay signed in", "You are signed out.", "Continue"},
	"tr": {"tr", "Oturumu kapat", "Oturumunuzu kapatmak istiyor musunuz?", "Oturumu kapat", "Oturumda kal", "Oturumunuz kapatıldı.", "Devam et"},
}

func logoutText(c *gin.Context) logoutPageText {
	lang := c.Query("ui_locales")
	if lang == "" {
		lang = c.GetHeader("Accept-Language")
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "tr") {
		return logoutPageTexts["tr"]
	}
	return logoutPageTexts["en"]
}

var logoutPage = template.Must(template.New("logout").Parse(`<!DOCTYPE html>
<html lang="{{.Text.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Text.Title}}</title>{{if .Next}}<meta http-equiv="refresh" content="0;url={{.Next}}">{{end}}
<style>
body{font-family:system-ui,sans-serif;background:#f3f4f6;color:#111827;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center}
main{background:#fff;border-radius:8px;padding:32px;max-width:360px;width:100%;margin:16px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.15)}
h1{font-size:20px;margin:0 0 24px}
button,a{display:block;box-sizing:border-box;width:100%;padding:10px;border-radius:6px;font-size:16px;text-decoration:none;margin-top:12px}
button{background:#1d4ed8;color:#fff;border:0;cursor:pointer}
a{color:#1d4ed8;border:1px solid #d1d5db}
@media (prefers-color-scheme:dark){body{background:#111827;color:#f9fafb}main{background:#1f2937}a{color:#93c5fd;border-color:#4b5563}}
</style></head><body><main>
{{if .Ask}}<h1>{{.Text.Question}}</h1>
<form method="post" action="logout">
<input type="hidden" name="confirmed" value="1">
{{range $k, $v := .Fields}}{{if $v}}<input type="hidden" name="{{$k}}" value="{{$v}}">
{{end}}{{end}}<button type="submit" id="logout-confirm">{{.Text.Confirm}}</button>
</form>
<a href="/">{{.Text.Stay}}</a>{{else}}<h1 id="logged_out">{{.Text.Done}}</h1>{{if .Next}}<a href="{{.Next}}">{{.Text.Continue}}</a>{{end}}{{end}}
</main></body></html>`))

// logoutPageCSP allows the page its style and its one form, and no script or
// frame: a framed button could be clicked without being seen.
const logoutPageCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// writeLogoutQuestion asks, with the request's parameters as hidden fields.
func writeLogoutQuestion(c *gin.Context, fields map[string]string) {
	writeLogoutPage(c, logoutPageData{Ask: true, Fields: fields})
}

// writeLoggedOut is the answer to a confirmed sign-out. It goes on to next from
// the page and not with a redirect, because a browser holds a redirect that
// follows a form to the page's form-action.
func writeLoggedOut(c *gin.Context, next string) {
	writeLogoutPage(c, logoutPageData{Next: next})
}

type logoutPageData struct {
	Ask    bool
	Text   logoutPageText
	Fields map[string]string
	Next   string
}

func writeLogoutPage(c *gin.Context, data logoutPageData) {
	data.Text = logoutText(c)
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", logoutPageCSP)
	c.Header("X-Frame-Options", "DENY")
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Status(http.StatusOK)
	_ = logoutPage.Execute(c.Writer, data)
}
