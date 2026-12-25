// Package sso implements the desktop OAuth Authorization-Code + PKCE flow over
// an RFC 8252 loopback redirect. The user authenticates (incl. MFA) in their
// default browser; the client captures the code on 127.0.0.1 and exchanges it
// for tokens. Mirrors the mobile app's oauth flow.
package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/openidx/openidx/agent/internal/transport"
)

const (
	// DesktopClientID is the public/PKCE client seeded by migration v85.
	DesktopClientID = "openidx-desktop"
	// LoopbackAddr / RedirectURI must match a registered redirect on the client.
	LoopbackAddr = "127.0.0.1:47600"
	RedirectURI  = "http://127.0.0.1:47600/callback"

	// MobileClientID is the public/PKCE native client seeded by migration v84.
	// Unlike the desktop client it registers a custom-scheme redirect, so the
	// browser can 302 straight back into the app — no loopback server needed.
	MobileClientID = "openidx-mobile"
	// MobileRedirectURI is the custom-scheme deep link the server redirects to
	// after authentication; Android/iOS route it back to the app.
	MobileRedirectURI = "openidx://oauth-callback"
)

// DefaultScopes requested at login.
var DefaultScopes = []string{"openid", "profile", "email", "offline_access"}

// Tokens is the result of a login or refresh.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	ExpiresAt    int64  `json:"expires_at"` // unix seconds
	// ClientID is the public client the session was issued to
	// (DesktopClientID or MobileClientID). A refresh or a revocation must
	// present the same client_id: the server refuses a refresh under another
	// client, and revokes nothing under another client while still answering
	// 200. Empty on a session stored by a build before this field existed;
	// see ClientOr.
	ClientID string `json:"client_id,omitempty"`
}

// ClientOr is the client_id to present for this session: the one it was
// issued to, or fallback for a session stored before that was recorded. The
// tray's sessions are desktop ones and the mobile app's are mobile ones, so
// each caller knows its own fallback.
func (t *Tokens) ClientOr(fallback string) string {
	if t != nil && t.ClientID != "" {
		return t.ClientID
	}
	return fallback
}

// TokenError is a non-200 answer from /oauth/token.
type TokenError struct {
	Status int
	Body   string
}

func (e *TokenError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("token endpoint returned %d: %s", e.Status, e.Body)
	}
	return fmt.Sprintf("token endpoint returned %d", e.Status)
}

// Rejected reports whether the server refused the grant itself (invalid_grant
// and its relatives come back as 400 or 401), as opposed to failing to answer.
// A rejected refresh token is dead and the session with it; a 5xx or a network
// error says nothing about the token and is worth retrying.
func (e *TokenError) Rejected() bool {
	return e.Status == http.StatusBadRequest || e.Status == http.StatusUnauthorized
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// callbackResult carries the loopback handler's outcome to Wait.
type callbackResult struct {
	code string
	err  error
}

// PendingLogin is an in-flight loopback OAuth flow: the callback listener is
// already bound and serving, and AuthURL is ready for the caller to open in a
// browser. Desktop opens it automatically (see Login); mobile hands it to the
// Dart layer's url_launcher. Wait blocks for the redirect and exchanges the
// code for tokens.
type PendingLogin struct {
	authURL   string
	ln        net.Listener
	srv       *http.Server
	resCh     chan callbackResult
	verifier  string
	state     string
	serverURL string
	agentID   string
}

// AuthURL is the OAuth authorize URL the browser must open to complete sign-in.
func (p *PendingLogin) AuthURL() string { return p.authURL }

// BindDevice names the enrolled device this session will belong to, so the
// server can bind the refresh-token family to it and an admin revoking the
// device revokes the session with it (migration v185). Empty on a machine that
// is not enrolled yet, which simply leaves the session unbound.
func (p *PendingLogin) BindDevice(agentID string) { p.agentID = agentID }

// StartLogin binds the loopback listener, starts the callback handler, and
// builds the authorize URL — but does NOT open a browser or block. The caller
// opens AuthURL() (or hands it to a mobile browser) and then calls Wait.
func StartLogin(serverURL string) (*PendingLogin, error) {
	return StartLoginWith(serverURL, LoginOptions{})
}

// LoginOptions adjusts an interactive sign-in.
type LoginOptions struct {
	// Fresh asks the server to authenticate the person again now, second
	// factor included, even when the browser already holds a session
	// (prompt=login and max_age=0, OIDC Core §3.1.2.1). A privileged launch
	// refused with step_up_required is cleared by a session whose factor was
	// just verified, and that is a new sign-in, not a reuse of the browser's.
	Fresh bool
}

// StartLoginWith is StartLogin with options.
func StartLoginWith(serverURL string, opts LoginOptions) (*PendingLogin, error) {
	serverURL = strings.TrimRight(serverURL, "/")

	pk, err := newPKCE()
	if err != nil {
		return nil, err
	}
	state, err := randomState()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", LoopbackAddr)
	if err != nil {
		return nil, fmt.Errorf("binding loopback %s: %w", LoopbackAddr, err)
	}

	resCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if e := q.Get("error"); e != "" {
			http.Error(w, "sign-in failed: "+e, http.StatusBadRequest)
			resCh <- callbackResult{err: fmt.Errorf("authorization error: %s", e)}
			return
		}
		if q.Get("state") != state {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			resCh <- callbackResult{err: fmt.Errorf("state mismatch")}
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "no code", http.StatusBadRequest)
			resCh <- callbackResult{err: fmt.Errorf("no authorization code")}
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body style="font-family:sans-serif;text-align:center;padding-top:80px">` +
			`<h2>Signed in to OpenIDX</h2><p>You can close this tab and return to the app.</p></body></html>`))
		resCh <- callbackResult{code: code}
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()

	// Use /oauth/authorize (v1). Both authorize endpoints now 302 to the one
	// login UI with a login_session; the page completes via POST /oauth/login,
	// which answers with a redirect_url carrying the code to our loopback.
	// v1 is kept because it is the endpoint this client has always used and
	// the one whose parameter handling matches what is sent below.
	authURL := desktopAuthorizeURL(serverURL, state, pk.challenge, opts)

	return &PendingLogin{
		authURL:   authURL,
		ln:        ln,
		srv:       srv,
		resCh:     resCh,
		verifier:  pk.verifier,
		state:     state,
		serverURL: serverURL,
	}, nil
}

// Wait blocks until the browser redirect is captured, the context is cancelled,
// or the timeout elapses, then tears down the listener and exchanges the code
// for tokens. It always closes the listener before returning.
func (p *PendingLogin) Wait(ctx context.Context) (*Tokens, error) {
	defer p.srv.Close()

	timeout := time.NewTimer(5 * time.Minute)
	defer timeout.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timeout.C:
		return nil, fmt.Errorf("sign-in timed out")
	case res := <-p.resCh:
		if res.err != nil {
			return nil, res.err
		}
		return exchange(ctx, p.serverURL, withDevice(url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {DesktopClientID},
			"code":          {res.code},
			"redirect_uri":  {RedirectURI},
			"code_verifier": {p.verifier},
		}, p.agentID))
	}
}

// desktopAuthorizeURL builds the authorize request for the loopback flow.
func desktopAuthorizeURL(serverURL, state, challenge string, opts LoginOptions) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {DesktopClientID},
		"redirect_uri":          {RedirectURI},
		"scope":                 {strings.Join(DefaultScopes, " ")},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if opts.Fresh {
		q.Set("prompt", "login")
		q.Set("max_age", "0")
	}
	return strings.TrimRight(serverURL, "/") + "/oauth/authorize?" + q.Encode()
}

// withDevice adds the enrolled device id to a token request when there is one.
// The server checks the claim against its own record of who enrolled the agent
// before binding anything to it (internal/oauth/device_binding.go); sending it
// is how a client asks to be revocable with its device.
func withDevice(form url.Values, agentID string) url.Values {
	if agentID != "" {
		form.Set("agent_id", agentID)
	}
	return form
}

// Login runs the interactive PKCE-loopback flow against serverURL (e.g.
// https://openidx.acme.example) and returns tokens. Blocks until the browser
// redirect is captured, the context is cancelled, or the timeout elapses.
// It is StartLogin + open-browser + Wait; desktop behavior is unchanged.
//
// Prefer LoginWithDevice on an enrolled machine: a session that names its
// device can be revoked with that device.
func Login(ctx context.Context, serverURL string) (*Tokens, error) {
	return LoginWithDevice(ctx, serverURL, "")
}

// LoginWithDevice is Login for an enrolled machine: agentID is the enrolled
// agent this session belongs to, which the server binds the refresh-token
// family to so revoking the device revokes the session (v185).
func LoginWithDevice(ctx context.Context, serverURL, agentID string) (*Tokens, error) {
	return LoginWithDeviceOptions(ctx, serverURL, agentID, LoginOptions{})
}

// LoginWithDeviceOptions is LoginWithDevice with options.
func LoginWithDeviceOptions(ctx context.Context, serverURL, agentID string, opts LoginOptions) (*Tokens, error) {
	p, err := StartLoginWith(serverURL, opts)
	if err != nil {
		return nil, err
	}
	p.BindDevice(agentID)
	if err := openBrowser(p.AuthURL()); err != nil {
		// Non-fatal: print the URL so the user can open it manually.
		fmt.Printf("Open this URL to sign in:\n  %s\n", p.AuthURL())
	}
	return p.Wait(ctx)
}

// MobileLogin is an in-flight custom-scheme (deep-link) PKCE flow. Unlike
// PendingLogin there is no loopback server: StartMobileLogin only generates the
// PKCE material + authorize URL, the app opens that URL in the system browser,
// the server redirects to openidx://oauth-callback?code=…&state=…, the OS routes
// that back to the app, and the app hands the callback URL to Exchange.
type MobileLogin struct {
	verifier  string
	state     string
	serverURL string
	agentID   string
}

// State returns the CSRF state value bound to this flow (for callers that want
// to validate it out-of-band; Exchange also enforces it).
func (m *MobileLogin) State() string { return m.state }

// ServerURL is the server this flow signs in to. It is persisted by Save, so a
// cold-started process still knows where the session it is finishing lives.
func (m *MobileLogin) ServerURL() string { return m.serverURL }

// BindDevice names the enrolled device this session will belong to. See
// PendingLogin.BindDevice; it is persisted by Save so a cold-started process
// still sends it (the Android case this whole flow exists for).
func (m *MobileLogin) BindDevice(agentID string) { m.agentID = agentID }

// StartMobileLogin generates PKCE + state and builds the openidx-mobile
// authorize URL for the custom-scheme redirect flow. It does NOT bind any
// listener or open a browser. Returns (flow, authURL, error).
func StartMobileLogin(serverURL string) (*MobileLogin, string, error) {
	serverURL = strings.TrimRight(serverURL, "/")

	pk, err := newPKCE()
	if err != nil {
		return nil, "", err
	}
	state, err := randomState()
	if err != nil {
		return nil, "", err
	}

	authURL := serverURL + "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {MobileClientID},
		"redirect_uri":          {MobileRedirectURI},
		"scope":                 {strings.Join(DefaultScopes, " ")},
		"code_challenge":        {pk.challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}.Encode()

	return &MobileLogin{
		verifier:  pk.verifier,
		state:     state,
		serverURL: serverURL,
	}, authURL, nil
}

// mobileLoginJSON is the on-disk form of a MobileLogin. MobileLogin's fields are
// unexported, so persistence marshals through this internal struct rather than
// exporting the flow's PKCE material on the public type.
type mobileLoginJSON struct {
	Verifier  string `json:"verifier"`
	State     string `json:"state"`
	ServerURL string `json:"server_url"`
	AgentID   string `json:"agent_id,omitempty"`
}

// Save persists the flow's PKCE verifier, state, and server URL to path (0600)
// so an in-flight mobile login survives a process restart. On Android the OS
// frequently kills the app while the system browser is foreground and then
// cold-starts it to deliver the openidx://oauth-callback redirect; the relaunched
// process has lost the in-memory flow, so it reloads it from here (see
// LoadMobileLogin) to complete the code exchange.
func (m *MobileLogin) Save(path string) error {
	data, err := json.Marshal(mobileLoginJSON{
		Verifier:  m.verifier,
		State:     m.state,
		ServerURL: m.serverURL,
		AgentID:   m.agentID,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// LoadMobileLogin reloads a persisted MobileLogin (see Save). It is the cold-start
// counterpart used when the app process was killed during the browser step and
// relaunched to deliver the deep-link callback.
func LoadMobileLogin(path string) (*MobileLogin, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is app-owned <configDir>/login_pending.json
	if err != nil {
		return nil, err
	}
	var mj mobileLoginJSON
	if err := json.Unmarshal(data, &mj); err != nil {
		return nil, fmt.Errorf("parsing persisted login: %w", err)
	}
	return &MobileLogin{
		verifier:  mj.Verifier,
		state:     mj.State,
		serverURL: mj.ServerURL,
		agentID:   mj.AgentID,
	}, nil
}

// Exchange validates the returned state against the one bound at StartMobileLogin
// and swaps the authorization code for tokens using the PKCE verifier.
func (m *MobileLogin) Exchange(ctx context.Context, code, state string) (*Tokens, error) {
	if state != m.state {
		return nil, fmt.Errorf("state mismatch")
	}
	if code == "" {
		return nil, fmt.Errorf("no authorization code")
	}
	return exchange(ctx, m.serverURL, withDevice(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {MobileClientID},
		"redirect_uri":  {MobileRedirectURI},
		"code_verifier": {m.verifier},
	}, m.agentID))
}

// Revoke asks the server to invalidate a refresh token (RFC 7009), so signing
// out ends the session on the SERVER rather than only deleting the copy on this
// device.
//
// Logout used to be authstore.Clear alone: the refresh token stayed valid for
// its full 30 days, so "sign out" left a live credential behind for anyone who
// had already taken a copy of it. /oauth/revoke authenticates the client but
// needs no secret for a public/PKCE client, which is what every native client
// here is.
//
// A failure is the caller's to decide about: the local session should be
// cleared either way (a user who signs out must not stay signed in because the
// network was down), but it should be said out loud rather than swallowed.
func Revoke(ctx context.Context, serverURL, clientID, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	form := url.Values{
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
		"client_id":       {clientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(serverURL, "/")+"/oauth/revoke", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := transport.HTTPClient(0).Do(req)
	if err != nil {
		return fmt.Errorf("revocation request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation endpoint returned %d", resp.StatusCode)
	}
	return nil
}

// Refresh exchanges a refresh token for a fresh access token using the desktop
// client. Desktop sessions were issued to DesktopClientID, so the refresh must
// present the same client_id.
func Refresh(ctx context.Context, serverURL, refreshToken string) (*Tokens, error) {
	return RefreshWithClient(ctx, serverURL, refreshToken, DesktopClientID)
}

// RefreshWithClient exchanges a refresh token for a fresh access token using the
// given public/PKCE client_id. A refresh must present the same client_id the
// session was issued to, so mobile sessions (MobileClientID) refresh via this
// variant rather than Refresh (which defaults to the desktop client).
func RefreshWithClient(ctx context.Context, serverURL, refreshToken, clientID string) (*Tokens, error) {
	return exchange(ctx, strings.TrimRight(serverURL, "/"), url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	})
}

func exchange(ctx context.Context, serverURL string, form url.Values) (*Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		serverURL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := transport.HTTPClient(0).Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &TokenError{Status: resp.StatusCode, Body: strings.TrimSpace(string(snippet))}
	}
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return nil, fmt.Errorf("decoding token response: %w", err)
	}
	exp := time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second).Unix()
	if tr.ExpiresIn == 0 {
		exp = time.Now().Add(time.Hour).Unix()
	}
	return &Tokens{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		IDToken:      tr.IDToken,
		ExpiresAt:    exp,
		ClientID:     form.Get("client_id"),
	}, nil
}
