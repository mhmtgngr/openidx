// Package e2efake is the server of the end-to-end device journey in CI, and
// the waits the journey makes against it (cmd/e2e-journey). It is test code:
// the agent does not import it.
//
// It answers the agent routes with the messages of api/agent-v1/, and holds a
// device to more than the access service does: the enrolment must name a
// device key and be signed with it, and every later request must carry a
// signature that key made, once. A request the service would refuse is refused
// here, and counted.
package e2efake

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/devicekey"
)

const (
	routes          = "/api/v1/access/agent/"
	signatureWindow = 5 * time.Minute
	agentID         = "agent-e2e"
	deviceID        = "device-e2e"
)

// State is what the fake server has seen.
type State struct {
	Enrollments   int    `json:"enrollments"`
	DeviceKeyKind string `json:"device_key_kind,omitempty"`
	// Configs and Reports count the requests answered; each was signed.
	Configs int  `json:"configs"`
	Reports int  `json:"reports"`
	Revoked bool `json:"revoked"`
	// RefusedRevoked counts the requests answered 403 agent_revoked.
	RefusedRevoked int `json:"refused_revoked"`
	// Refused holds why each other request was refused. The journey wants none.
	Refused []string `json:"refused,omitempty"`
}

// Server is the fake access service.
type Server struct {
	logger      *zap.Logger
	enrollToken string
	authToken   string
	messages    map[string]map[string]any

	mu    sync.Mutex
	state State
	key   *ecdsa.PublicKey
	spent map[string]bool
}

// New reads the messages in contractDir (api/agent-v1) and returns a server
// that enrols the device that presents enrollToken.
func New(logger *zap.Logger, contractDir, enrollToken string) (*Server, error) {
	if enrollToken == "" {
		return nil, errors.New("an enrolment token is required")
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	s := &Server{logger: logger, enrollToken: enrollToken, authToken: hex.EncodeToString(secret),
		messages: map[string]map[string]any{}, spent: map[string]bool{}}
	for _, name := range []string{"enroll-request", "enroll-response", "config-response", "report-request", "report-response", "tpm-unavailable-request", "tpm-challenge-request"} {
		raw, err := os.ReadFile(filepath.Join(contractDir, name+".json"))
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		s.messages[name] = m
	}
	return s, nil
}

// State returns a copy of what the server has seen.
func (s *Server) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state
	st.Refused = slices.Clone(st.Refused)
	return st
}

// Revoke does what an administrator's revoke does to the agent routes.
func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Revoked = true
}

// Admin is the journey's own interface: GET /state and POST /revoke. It is
// served apart from the agent routes, on loopback.
func (s *Server) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, s.State())
	})
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, _ *http.Request) {
		s.Revoke()
		answer(w, http.StatusOK, s.State())
	})
	return mux
}

// ServeHTTP answers the agent routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		s.refuse(w, r, http.StatusBadRequest, "the body could not be read", "")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	route := r.Method + " " + strings.TrimPrefix(r.URL.Path, routes)
	s.logger.Info("request", zap.String("route", route))
	switch route {
	case "POST enroll":
		s.enroll(w, r, body)
	case "GET config":
		if s.device(w, r, body) {
			s.state.Configs++
			answer(w, http.StatusOK, s.config())
		}
	case "POST report":
		if !s.device(w, r, body) {
			return
		}
		if err := s.shaped("report-request", body, "agent_id", "device_id", "results", "reported_at", "signs_requests"); err != nil {
			s.refuseLocked(w, r, http.StatusBadRequest, err.Error(), "")
			return
		}
		s.state.Reports++
		res := s.message("report-response")
		delete(res, "org_network_policy")
		answer(w, http.StatusOK, res)
	case "POST tpm/challenge":
		// An agent whose key is not in a TPM says so. One whose key is gets the
		// answer of a server without attestation: the fake opens no credential.
		if !s.device(w, r, body) {
			return
		}
		if s.shaped("tpm-challenge-request", body, "ak_public") == nil {
			answer(w, http.StatusNotFound, map[string]string{"error": "no such route"})
			return
		}
		if err := s.shaped("tpm-unavailable-request", body, "unavailable"); err != nil {
			s.refuseLocked(w, r, http.StatusBadRequest, err.Error(), "")
			return
		}
		answer(w, http.StatusOK, map[string]any{})
	default:
		s.refuseLocked(w, r, http.StatusNotFound, "no such route", "")
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Header.Get("Authorization") != "Bearer "+s.enrollToken {
		s.refuseLocked(w, r, http.StatusUnauthorized, "wrong enrolment token", "")
		return
	}
	if s.state.Revoked {
		s.refuseRevoked(w)
		return
	}
	if err := s.shaped("enroll-request", body, "token", "hostname", "os", "device_fingerprint", "device_key"); err != nil {
		s.refuseLocked(w, r, http.StatusBadRequest, err.Error(), "")
		return
	}
	var req struct {
		DeviceKey struct {
			PublicKey string `json:"public_key"`
			Kind      string `json:"kind"`
		} `json:"device_key"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		s.refuseLocked(w, r, http.StatusBadRequest, err.Error(), "")
		return
	}
	pub, err := parseKey(req.DeviceKey.PublicKey)
	if err != nil {
		s.refuseLocked(w, r, http.StatusBadRequest, err.Error(), "device_key_invalid")
		return
	}
	// An enrolment has no agent id yet, so none is in the signed text.
	if err := s.verify(r, pub, "", body); err != nil {
		s.refuseLocked(w, r, http.StatusUnauthorized, err.Error(), "device_signature_invalid")
		return
	}
	s.key = pub
	s.state.Enrollments++
	s.state.DeviceKeyKind = req.DeviceKey.Kind
	res := s.message("enroll-response")
	// No overlay and no push approver: neither exists here.
	for _, k := range []string{"ziti_jwt", "ziti_service", "push_enroll_token", "push_enroll_path", "push_enroll_expires_in"} {
		delete(res, k)
	}
	res["agent_id"], res["device_id"], res["auth_token"] = agentID, deviceID, s.authToken
	res["device_key_bound"] = true
	answer(w, http.StatusOK, res)
}

// config is the golden configuration without what would change the machine the
// journey runs on (network policy, remote support, updates, commands), and with
// a report interval short enough to wait for.
func (s *Server) config() map[string]any {
	c := s.message("config-response")
	for _, k := range []string{"org_network_policy", "remote_support", "update", "commands", "unclaimed"} {
		delete(c, k)
	}
	c["report_interval"] = "5s"
	return c
}

// device checks the credential and the signature of a request from the
// enrolled device, and answers when it refuses.
func (s *Server) device(w http.ResponseWriter, r *http.Request, body []byte) bool {
	token := r.Header.Get("X-Auth-Token")
	if token == "" {
		token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if s.key == nil || token != s.authToken || r.Header.Get("X-Agent-ID") != agentID {
		s.refuseLocked(w, r, http.StatusUnauthorized, "unknown agent or credential", "")
		return false
	}
	if s.state.Revoked {
		s.refuseRevoked(w)
		return false
	}
	if err := s.verify(r, s.key, agentID, body); err != nil {
		code := "device_signature_invalid"
		if r.Header.Get(devicekey.HeaderSignature) == "" {
			code = "device_signature_required"
		}
		s.refuseLocked(w, r, http.StatusUnauthorized, err.Error(), code)
		return false
	}
	return true
}

// verify checks the device-key signature, and spends it.
func (s *Server) verify(r *http.Request, pub *ecdsa.PublicKey, agent string, body []byte) error {
	unix, err := strconv.ParseInt(r.Header.Get(devicekey.HeaderTimestamp), 10, 64)
	if err != nil {
		return errors.New("no signature timestamp")
	}
	if d := time.Since(time.Unix(unix, 0)); d > signatureWindow || d < -signatureWindow {
		return errors.New("the signature's timestamp is outside the accepted window")
	}
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get(devicekey.HeaderSignature))
	if err != nil {
		return errors.New("the signature is not base64")
	}
	path := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	input, err := devicekey.RequestSigningInput(r.Method, path, agent, unix, body)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(input)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("the signature does not verify against the device key")
	}
	// R names the signature: (R, S) and (R, -S) both verify.
	var parts struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &parts); err != nil {
		return err
	}
	if s.spent[parts.R.String()] {
		return errors.New("this signed request was already used")
	}
	s.spent[parts.R.String()] = true
	return nil
}

// shaped holds a request to its golden message: no field the message does not
// have, and every required one.
func (s *Server) shaped(name string, body []byte, required ...string) error {
	var got map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&got); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for k := range got {
		if _, ok := s.messages[name][k]; !ok {
			return fmt.Errorf("%s: field %q is not in the golden message", name, k)
		}
	}
	for _, k := range required {
		if _, ok := got[k]; !ok {
			return fmt.Errorf("%s: field %q is missing", name, k)
		}
	}
	return nil
}

// message is a copy of a golden message, one level deep.
func (s *Server) message(name string) map[string]any {
	out := make(map[string]any, len(s.messages[name]))
	for k, v := range s.messages[name] {
		out[k] = v
	}
	return out
}

func (s *Server) refuseRevoked(w http.ResponseWriter) {
	s.state.RefusedRevoked++
	answer(w, http.StatusForbidden, map[string]string{"error": "agent revoked", "code": "agent_revoked"})
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, status int, why, code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuseLocked(w, r, status, why, code)
}

func (s *Server) refuseLocked(w http.ResponseWriter, r *http.Request, status int, why, code string) {
	entry := r.Method + " " + r.URL.Path + ": " + why
	s.state.Refused = append(s.state.Refused, entry)
	s.logger.Warn("refused", zap.Int("status", status), zap.String("request", entry))
	answer(w, status, map[string]string{"error": why, "code": code})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("the device key is not base64")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("the device key is not a PKIX public key")
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("the device key is not an ECDSA key")
	}
	return pub, nil
}
