package userclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	// ClientID is the public client seeded by migration v289.
	ClientID = "openidx-cli"
	// RedirectURI is the registered loopback address. It has no port: the
	// server accepts any port on it (RFC 8252 §7.3).
	RedirectURI = "http://127.0.0.1/callback"
)

// DefaultScopes requested at sign-in.
var DefaultScopes = []string{"openid", "profile", "email", "offline_access"}

const loginTimeout = 5 * time.Minute

// acrFreshFactor is the server's class for a second factor verified just now.
const acrFreshFactor = "urn:openidx:mfa:fresh"

// Client is one run of the command.
type Client struct {
	Store Store
	HTTP  *http.Client
	// Notices receives what the person has to read while a command runs. No
	// token is ever written to it.
	Notices io.Writer
	// OpenBrowser shows the sign-in page.
	OpenBrowser func(string) error
}

// New returns a client that follows no redirect: a redirected token request
// would carry its body to wherever the answer pointed.
func New(store Store, notices io.Writer) *Client {
	return &Client{
		Store:   store,
		Notices: notices,
		HTTP: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		OpenBrowser: openBrowser,
	}
}

// Printable drops control characters from text the server sent, so that it
// cannot drive the terminal it is printed on.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// serverURL accepts an https address, or http on this machine only.
func serverURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the server must be an address such as https://openidx.example.com")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return nil, errors.New("the server must use https (http is accepted for this machine only)")
	}
	return u, nil
}

type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
}

// discover reads the server's OpenID configuration. Its issuer must be the
// address asked (OIDC Discovery §4.3), and every endpoint must be on it.
func (c *Client) discover(ctx context.Context, server *url.URL) (*discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.String()+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the server's configuration: %w", err)
	}
	defer resp.Body.Close()
	var doc discovery
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil {
		return nil, fmt.Errorf("%s did not answer with an OpenID configuration (status %d)", server, resp.StatusCode)
	}
	if strings.TrimRight(doc.Issuer, "/") != server.String() {
		return nil, fmt.Errorf("wrong issuer: %s says it is %q; sign in with --server set to the server's issuer", server, Printable(doc.Issuer))
	}
	for _, endpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.UserInfoEndpoint, doc.RevocationEndpoint} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != server.Scheme || u.Host != server.Host || u.User != nil {
			return nil, fmt.Errorf("wrong issuer: the server's configuration names an endpoint that is not on %s", server)
		}
	}
	return &doc, nil
}

func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// LoginOptions adjusts a sign-in.
type LoginOptions struct {
	Server   string
	ClientID string
	// Fresh asks the server to authenticate the person again, second factor
	// included, though the browser already holds a session.
	Fresh     bool
	NoBrowser bool
}

type callback struct {
	code string
	err  error
}

// Login runs the authorization code flow with PKCE through the system browser,
// taking the answer on a random port of 127.0.0.1, and stores the tokens.
func (c *Client) Login(ctx context.Context, opts LoginOptions) error {
	server, err := serverURL(opts.Server)
	if err != nil {
		return err
	}
	clientID := opts.ClientID
	if clientID == "" {
		clientID = ClientID
	}
	doc, err := c.discover(ctx, server)
	if err != nil {
		return err
	}
	var state, nonce, verifier string
	for _, v := range []*string{&state, &nonce, &verifier} {
		if *v, err = randomValue(); err != nil {
			return err
		}
	}
	challenge := sha256.Sum256([]byte(verifier))

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen for the sign-in answer: %w", err)
	}
	redirect := "http://" + listener.Addr().String() + "/callback"
	answers := make(chan callback, 1)
	srv := &http.Server{Handler: callbackHandler(state, doc.Issuer, answers), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(listener) }()
	defer func() {
		// Shutdown, so that the browser gets its page before the port closes.
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(stop)
	}()

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"scope":                 {strings.Join(DefaultScopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	if opts.Fresh {
		q.Set("prompt", "login")
		q.Set("max_age", "0")
		// Without it a browser the person trusted is let past the second factor.
		q.Set("acr_values", acrFreshFactor)
	}
	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return err
	}
	authURL.RawQuery = q.Encode()
	_, _ = fmt.Fprintf(c.Notices, "Open this address to sign in:\n  %s\n", authURL)
	if !opts.NoBrowser {
		if err := c.OpenBrowser(authURL.String()); err != nil {
			_, _ = fmt.Fprintln(c.Notices, "The browser could not be started; open the address yourself.")
		}
	}

	var answer callback
	select {
	case answer = <-answers:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(loginTimeout):
		return errors.New("sign-in timed out")
	}
	if answer.err != nil {
		return answer.err
	}

	tok, err := c.tokenRequest(ctx, doc.TokenEndpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {answer.code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
	if err != nil {
		return fmt.Errorf("sign-in failed: %w", err)
	}
	if err := checkIDToken(tok.IDToken, doc.Issuer, clientID, nonce); err != nil {
		return fmt.Errorf("sign-in refused: %w", err)
	}

	unlock, err := c.Store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	previous, _ := c.Store.Load()
	if err := c.Store.Save(&Session{
		Server:             server.String(),
		ClientID:           clientID,
		TokenEndpoint:      doc.TokenEndpoint,
		UserInfoEndpoint:   doc.UserInfoEndpoint,
		RevocationEndpoint: doc.RevocationEndpoint,
		AccessToken:        tok.AccessToken,
		RefreshToken:       tok.RefreshToken,
		ExpiresAt:          tok.expiry(),
	}); err != nil {
		return err
	}
	if previous != nil {
		if err := c.revoke(ctx, previous); err != nil {
			_, _ = fmt.Fprintln(c.Notices, "The tokens of the previous sign-in could not be revoked; they expire on their own.")
		}
	}
	return nil
}

// callbackHandler takes the one answer of the authorization server.
func callbackHandler(state, issuer string, answers chan<- callback) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var answer callback
		switch {
		case subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1:
			answer.err = errors.New("sign-in refused: wrong state in the answer")
		case q.Has("iss") && q.Get("iss") != issuer: // RFC 9207
			answer.err = errors.New("sign-in refused: wrong issuer in the answer")
		case q.Get("error") != "":
			answer.err = fmt.Errorf("sign-in refused by the server: %s %s", Printable(q.Get("error")), Printable(q.Get("error_description")))
		case q.Get("code") == "":
			answer.err = errors.New("sign-in failed: the answer carries no code")
		default:
			answer.code = q.Get("code")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if answer.err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "Sign-in failed. See the terminal.\n")
		} else {
			_, _ = io.WriteString(w, "You can close this tab and return to the terminal.\n")
		}
		select {
		case answers <- answer:
		default: // only the first answer counts
		}
	})
	return mux
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (t *tokenResponse) expiry() time.Time {
	return time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
}

// errRefused means the token endpoint refused the grant itself, as opposed to
// failing to answer.
var errRefused = errors.New("the server refused the request")

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.HTTP.Do(req)
}

func (c *Client) tokenRequest(ctx context.Context, endpoint string, form url.Values) (*tokenResponse, error) {
	resp, err := c.postForm(ctx, endpoint, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &refusal)
		reason := Printable(strings.TrimSpace(refusal.Error + " " + refusal.Description))
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("%w: %s", errRefused, reason)
		}
		return nil, fmt.Errorf("the token endpoint answered %d %s", resp.StatusCode, reason)
	}
	var tok tokenResponse
	if json.Unmarshal(body, &tok) != nil || tok.AccessToken == "" {
		return nil, errors.New("the token endpoint's answer holds no access token")
	}
	return &tok, nil
}

// checkIDToken checks the claims of an ID token received directly from the
// token endpoint over TLS, where OIDC Core §3.1.3.7 accepts the connection in
// place of the signature.
func checkIDToken(idToken, issuer, clientID, nonce string) error {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return errors.New("no ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("the ID token cannot be read")
	}
	var claims struct {
		Issuer   string          `json:"iss"`
		Audience json.RawMessage `json:"aud"`
		Expiry   float64         `json:"exp"`
		Nonce    string          `json:"nonce"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return errors.New("the ID token cannot be read")
	}
	var audiences []string
	if json.Unmarshal(claims.Audience, &audiences) != nil {
		var one string
		_ = json.Unmarshal(claims.Audience, &one)
		audiences = []string{one}
	}
	switch {
	case claims.Issuer != issuer:
		return errors.New("wrong issuer in the ID token")
	case !slices.Contains(audiences, clientID):
		return errors.New("the ID token is for another application")
	case time.Now().After(time.Unix(int64(claims.Expiry), 0).Add(time.Minute)):
		return errors.New("the ID token has expired")
	case claims.Nonce != nonce:
		return errors.New("wrong nonce in the ID token")
	}
	return nil
}

// session returns the stored session with an access token that can be used,
// refreshing it under the lock. stale is a token the server has just refused.
func (c *Client) session(ctx context.Context, stale string) (*Session, error) {
	unlock, err := c.Store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := c.Store.Load()
	if err != nil {
		return nil, err
	}
	// Another process may have refreshed while this one waited for the lock.
	if s.AccessToken != stale && time.Until(s.ExpiresAt) > time.Minute {
		return s, nil
	}
	if s.RefreshToken == "" {
		return nil, fmt.Errorf("the sign-in has ended: %w", ErrNotSignedIn)
	}
	tok, err := c.tokenRequest(ctx, s.TokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {s.ClientID},
		"refresh_token": {s.RefreshToken},
	})
	// A refusal for the address alone leaves the token good where it was
	// issued, so it is kept.
	if errors.Is(err, errRefused) && !strings.Contains(err.Error(), "session_address_changed") {
		if derr := c.Store.Delete(); derr != nil {
			return nil, derr
		}
		return nil, fmt.Errorf("the sign-in has ended (%v): %w", err, ErrNotSignedIn)
	}
	if err != nil {
		return nil, fmt.Errorf("refresh the sign-in: %w", err)
	}
	s.AccessToken, s.ExpiresAt = tok.AccessToken, tok.expiry()
	if tok.RefreshToken != "" { // rotated: the old one is spent
		s.RefreshToken = tok.RefreshToken
	}
	if err := c.Store.Save(s); err != nil {
		return nil, err
	}
	return s, nil
}

// revoke ends the session's tokens at the server (RFC 7009).
func (c *Client) revoke(ctx context.Context, s *Session) error {
	var errs []error
	for _, t := range []struct{ value, hint string }{
		{s.RefreshToken, "refresh_token"},
		{s.AccessToken, "access_token"},
	} {
		if t.value == "" {
			continue
		}
		resp, err := c.postForm(ctx, s.RevocationEndpoint, url.Values{
			"client_id": {s.ClientID}, "token": {t.value}, "token_type_hint": {t.hint},
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("the revocation endpoint answered %d", resp.StatusCode))
		}
	}
	return errors.Join(errs...)
}

// Logout revokes the tokens and removes them. They are removed even when the
// server could not be told, and that is reported.
func (c *Client) Logout(ctx context.Context) error {
	unlock, err := c.Store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	s, loadErr := c.Store.Load()
	if errors.Is(loadErr, ErrNotSignedIn) {
		return ErrNotSignedIn
	}
	revokeErr := loadErr
	if s != nil {
		revokeErr = c.revoke(ctx, s)
	}
	if err := c.Store.Delete(); err != nil {
		return err
	}
	if revokeErr != nil {
		return fmt.Errorf("the tokens were removed from this machine, but the server did not revoke them: %w", revokeErr)
	}
	return nil
}

// openBrowser hands the address to the system, as one argument and through no shell.
func openBrowser(address string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	case "darwin":
		cmd = exec.Command("open", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
