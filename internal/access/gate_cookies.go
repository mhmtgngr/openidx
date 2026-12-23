package access

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/gatecookie"
)

// The proxy's own cookies. One predicate, sessionCookieSecure, decides both
// the Secure attribute and the __Host- prefix, so a cookie is read under the
// name it was written under and the two cannot disagree.

func (s *Service) proxyCookieName(c *gin.Context) string {
	return gatecookie.ProxySession(sessionCookieSecure(c, s.config))
}

// proxyCookie is the request's proxy session cookie, under the one name that is
// read on this transport.
func (s *Service) proxyCookie(c *gin.Context) (string, error) {
	return c.Cookie(s.proxyCookieName(c))
}

// preLoginLifetime is how long a sign-in may take, the life of its state.
const preLoginLifetime = 600

// bindSignInToBrowser sets the pre-login cookie on the browser starting a
// sign-in and returns what the stored state keeps of it. A browser that already
// has one keeps it, so two tabs signing in at once both complete.
//
// Without it a link to the callback of one person's sign-in signs whoever
// follows it in as that person.
func (s *Service) bindSignInToBrowser(c *gin.Context) (string, error) {
	secure := sessionCookieSecure(c, s.config)
	name := gatecookie.ProxyLogin(secure)
	value, err := c.Cookie(name)
	if raw, decodeErr := hex.DecodeString(value); err != nil || decodeErr != nil || len(raw) != 32 {
		fresh := make([]byte, 32)
		if _, err := rand.Read(fresh); err != nil {
			return "", err
		}
		value = hex.EncodeToString(fresh)
	}
	// The Secure flag is computed, not a literal, so the scanner cannot see it.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    value,
		MaxAge:   preLoginLifetime,
		Path:     "/",
		Secure:   secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return browserDigest(value), nil
}

func browserDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// startedThisSignIn reports whether the request carries the pre-login cookie
// the state was bound to. A state bound to no browser completes in none.
func (s *Service) startedThisSignIn(c *gin.Context, bound string) bool {
	value, err := c.Cookie(gatecookie.ProxyLogin(sessionCookieSecure(c, s.config)))
	if err != nil || value == "" || bound == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(browserDigest(value)), []byte(bound)) == 1
}

// refuseLogoutGet answers a GET of the sign-out path. It is registered rather
// than left out so that the answer says which method signs out: an image or a
// link on any page can send a GET.
func (s *Service) refuseLogoutGet(c *gin.Context) {
	c.Header("Allow", http.MethodPost)
	c.JSON(http.StatusMethodNotAllowed, gin.H{"error": "sign out with a POST from this site"})
}

// sameOriginWrite reports whether a write came from a page of the host it is
// addressed to. A browser that sends Fetch Metadata says so itself; for one
// that does not, the Origin, or without it the Referer, has to name this host
// and port, over TLS where the cookie is a TLS one. A request that says neither
// is refused.
func (s *Service) sameOriginWrite(c *gin.Context) bool {
	if site := c.GetHeader("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	source := c.GetHeader("Origin")
	if source == "" {
		source = c.GetHeader("Referer")
	}
	return ownOrigin(source, s.browserHost(c), sessionCookieSecure(c, s.config))
}

// ownOrigin reports whether an Origin or Referer value names ownHost and its
// port, over TLS where secure says the application is served over TLS.
func ownOrigin(source, ownHost string, secure bool) bool {
	u, err := url.Parse(source)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if secure && u.Scheme != "https" {
		return false
	}
	defaultPort := "80"
	if secure || u.Scheme == "https" {
		defaultPort = "443"
	}
	withPort := func(hostport string) string {
		if _, _, err := net.SplitHostPort(hostport); err != nil {
			hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), defaultPort)
		}
		return strings.ToLower(hostport)
	}
	return withPort(u.Host) == withPort(ownHost)
}
