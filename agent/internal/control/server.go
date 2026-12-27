package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Server is the local control-plane HTTP/JSON transport over an *Engine. A
// desktop GUI talks to it over a Unix domain socket (non-Windows) or a
// loopback TCP port guarded by a bearer token (Windows). It is a thin adapter:
// every route delegates to a facade method and relays its JSON string / error.
type Server struct {
	engine *Engine
	logger *zap.Logger

	ln    net.Listener
	addr  string // socket path (UDS) or host:port (Windows)
	token string // required bearer on Windows loopback; empty for UDS
	http  *http.Server
}

// NewServer builds a control server bound to a platform-appropriate listener
// (UDS on non-Windows, loopback+token on Windows). Call Serve to run it.
func NewServer(engine *Engine, logger *zap.Logger) (*Server, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	ln, addr, token, err := newListener()
	if err != nil {
		return nil, err
	}
	s := &Server{
		engine: engine,
		logger: logger,
		ln:     ln,
		addr:   addr,
		token:  token,
	}
	s.http = &http.Server{
		Handler:           s.authWrap(s.routes()),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s, nil
}

// Addr reports the socket path (UDS) or host:port (Windows loopback) clients
// connect to.
func (s *Server) Addr() string { return s.addr }

// Token reports the bearer token required on the loopback transport (Windows);
// empty on UDS (which is guarded by 0600 filesystem permissions instead).
func (s *Server) Token() string { return s.token }

// Serve runs the control server until ctx is cancelled, then shuts down
// gracefully and releases the listener.
func (s *Server) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		err := s.http.Serve(s.ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	s.logger.Info("control server listening", zap.String("addr", s.addr))

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutCtx)
		s.engine.closeAll()
		cleanupListener(s.addr)
		return nil
	case err := <-errCh:
		s.engine.closeAll()
		cleanupListener(s.addr)
		return err
	}
}

// maxRequestBody bounds a request body. The largest a client sends is an access
// request's reason.
const maxRequestBody = 64 << 10

// authWrap enforces the bearer token when one is configured (Windows loopback)
// and limits the size of the request body.
//
// The comparison is constant-time. It used to be a plain `!=` on the header,
// which Go implements as a byte-wise compare that returns at the first
// difference, so the time it takes leaks how many leading bytes were right. This
// is the one place in the product where that leak is at its most usable: the
// caller is on the same machine, so there is no network jitter to hide in, and
// it can retry as fast as the loop allows. internal/oauth compares the client
// secret with subtle.ConstantTimeCompare for exactly this reason; this one was
// missed, and it guards more — /token hands out the signed-in user's access
// token, /pam/connect launches a privileged session, /ziti/dial opens the
// overlay.
func (s *Server) authWrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			want := "Bearer " + s.token
			got := r.Header.Get("Authorization")
			if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				writeErr(w, http.StatusUnauthorized, "invalid control token")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("POST /enroll", s.handleEnroll)
	mux.HandleFunc("GET /posture", s.handlePosture)
	mux.HandleFunc("GET /doctor", s.handleDoctor)
	mux.HandleFunc("POST /doctor/repair", s.handleDoctorRepair)
	mux.HandleFunc("GET /device-state", s.handleDeviceState)
	mux.HandleFunc("GET /token", s.handleToken)
	mux.HandleFunc("GET /pam/entries", s.handlePamList)
	mux.HandleFunc("POST /pam/connect", s.handlePamConnect)
	mux.HandleFunc("POST /pam/request", s.handlePamRequest)
	mux.HandleFunc("POST /ziti/dial", s.handleZitiDial)
	mux.HandleFunc("POST /ziti/close", s.handleZitiClose)
	return mux
}

// ---- handlers ----------------------------------------------------------

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	out, err := s.engine.Status()
	writeEngineJSON(w, out, err)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	out, err := s.engine.Login()
	writeEngineJSON(w, out, err)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Logout(); err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
		// Server is the URL the user entered on the GUI's enrol screen. A fresh
		// install has no agent.json and so no server of its own. The GUI always
		// sent this field, and the strict decoder used to refuse the request
		// as an unknown field, so desktop enrolment could not succeed.
		Server string `json:"server"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Code == "" {
		writeErr(w, http.StatusBadRequest, "code is required")
		return
	}
	server := strings.TrimSpace(body.Server)
	if server != "" {
		if err := checkServerURL(server); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	out, err := s.engine.enrollAt(body.Code, server)
	writeEngineJSON(w, out, err)
}

// checkServerURL accepts a server URL for enrolment only if it is https, or
// http to a loopback host. That is the rule the updater applies to what it
// fetches (requireSecureURL in agent/internal/updater). Over plain http the
// enrolment code and the agent credential the server answers with would cross
// the network in the clear, so anyone on the path could enrol in this device's
// place or keep its credential. A loopback server has no network path to
// listen on, which is why it is the one exception.
func checkServerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server is not a URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("server %q has no host; enter it as https://host", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
		return fmt.Errorf("server uses http://%s, which would send the enrolment code "+
			"and the device credential in the clear; use https", u.Hostname())
	default:
		return fmt.Errorf("server uses scheme %q; only https (or http to loopback) is accepted", u.Scheme)
	}
}

func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	out, err := s.engine.Posture()
	writeEngineJSON(w, out, err)
}

// handleDeviceState reports what the server currently allows this device to do
// — pending admin approval, active, suspended, revoked — and whether it has
// earned device trust, so the desktop GUI can show the difference instead of
// showing a device that is waiting as one that is broken.
func (s *Server) handleDeviceState(w http.ResponseWriter, r *http.Request) {
	out, err := s.engine.DeviceState()
	writeEngineJSON(w, out, err)
}

// handleToken hands the desktop GUI an access token for the session the engine
// owns, so it can call the backend REST APIs (the apps/resources screens) as
// the signed-in user instead of sending no Authorization header at all. The
// engine refreshes transparently, so the caller always gets a usable token or a
// 401 telling it to sign in. The token never leaves this machine: the control
// socket is 0600 (unix) or loopback with a bearer token (Windows).
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	tok, err := s.engine.AccessToken()
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"access_token": tok})
}

func (s *Server) handlePamList(w http.ResponseWriter, r *http.Request) {
	out, err := s.engine.PamList()
	writeEngineJSON(w, out, err)
}

func (s *Server) handlePamConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EntryID string `json:"entry_id"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.EntryID == "" {
		writeErr(w, http.StatusBadRequest, "entry_id is required")
		return
	}
	url, err := s.engine.PamConnect(body.EntryID)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"connect_url": url})
}

func (s *Server) handlePamRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EntryID string `json:"entry_id"`
		Reason  string `json:"reason"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.EntryID == "" {
		writeErr(w, http.StatusBadRequest, "entry_id is required")
		return
	}
	if err := s.engine.PamRequest(body.EntryID, body.Reason); err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleZitiDial(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Service string `json:"service"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Service == "" {
		writeErr(w, http.StatusBadRequest, "service is required")
		return
	}
	addr, err := s.engine.ZitiDial(body.Service)
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"local_addr": addr})
}

func (s *Server) handleZitiClose(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Service string `json:"service"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Service == "" {
		writeErr(w, http.StatusBadRequest, "service is required")
		return
	}
	if err := s.engine.ZitiClose(body.Service); err != nil {
		writeEngineErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- transport helpers -------------------------------------------------

// decodeBody strictly decodes a JSON request body; on malformed JSON it writes
// a 400 and returns false. An empty body decodes to the zero value (per-field
// validation happens in the handler).
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "the request is too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// writeEngineJSON relays a facade method's (jsonString, error) result: the
// engine already produced a JSON document, so it is written verbatim.
func writeEngineJSON(w http.ResponseWriter, jsonStr string, err error) {
	if err != nil {
		writeEngineErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(jsonStr))
}

// writeEngineErr maps a facade error to an HTTP status: not-authenticated →
// 401, everything else → 500.
func writeEngineErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, errNotAuthenticated) {
		status = http.StatusUnauthorized
	}
	writeErr(w, status, err.Error())
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
