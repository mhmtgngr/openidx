//go:build linux && cgo

package access

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// tpmServer is the real agent routes over a fresh organization, with one
// enrolled device whose key is in the given simulated TPM.
type tpmServer struct {
	t       *testing.T
	db      *database.PostgresDB
	orgID   string
	router  *gin.Engine
	agentID string
	token   string
	device  *simKey
}

func newTPMServer(t *testing.T, db *database.PostgresDB, orgID string, device *simKey) *tpmServer {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := &tpmServer{t: t, db: db, orgID: orgID, router: gin.New(), device: device,
		agentID: "agent-" + orgID[:8], token: "credential-" + orgID[:8]}
	octx := orgctx.With(t.Context(), orgctx.Org{ID: orgID})
	if _, err := db.Pool.Exec(octx, `
		INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, org_id, device_public_key, device_key_kind)
		VALUES ($1, $1, $2, 'active', $3, $4, 'tpm')`,
		s.agentID, sha256Hex(s.token), orgID, device.publicKeyBase64(t)); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	h.RegisterAgentPublicRoutes(s.router.Group("/api/v1/access"))
	h.RegisterAgentAdminRoutes(s.router.Group("/api/v1/access", func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: orgID}))
		c.Next()
	}), nil, nil, nil)
	return s
}

// send makes a device request signed with signer (nil: unsigned).
func (s *tpmServer) send(path string, body any, signer *simKey) *httptest.ResponseRecorder {
	s.t.Helper()
	raw, _ := json.Marshal(body)
	path = "/api/v1/access" + path
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("X-Agent-ID", s.agentID)
	req.Header.Set("X-Auth-Token", s.token)
	if signer != nil {
		now := time.Now().Unix()
		input, err := agentRequestSigningInput(http.MethodPost, path, s.agentID, now, raw)
		if err != nil {
			s.t.Fatal(err)
		}
		req.Header.Set(headerAgentKeyTimestamp, strconv.FormatInt(now, 10))
		req.Header.Set(headerAgentKeySignature, b64(signer.sign(s.t, input)))
	}
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	return w
}

func (s *tpmServer) admin(method, path, body string) *httptest.ResponseRecorder {
	s.t.Helper()
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/access"+path, strings.NewReader(body)))
	return w
}

// fleet is the device's attestation as Agent Fleet reads it.
func (s *tpmServer) fleet() tpmView {
	s.t.Helper()
	w := s.admin(http.MethodGet, "/agents", "")
	var list []agentRecord
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 {
		s.t.Fatalf("fleet: %d %s", w.Code, w.Body)
	}
	return list[0].TPM
}

func (s *tpmServer) setRoots(pem string, want int) {
	s.t.Helper()
	body, _ := json.Marshal(map[string]string{"tpm_ek_roots": pem})
	if w := s.admin(http.MethodPut, "/agent/settings", string(body)); w.Code != want {
		s.t.Fatalf("set roots: %d %s, want %d", w.Code, w.Body, want)
	}
}

// challenge asks for a challenge and opens it in tpm.
func (s *tpmServer) challenge(tpm *simTPM, ekCert []byte) (tpmChallengeResponse, []byte) {
	s.t.Helper()
	req := tpmChallengeRequest{AKPublic: b64(tpm.akPublic)}
	if ekCert != nil {
		req.EKCertificate = b64(ekCert)
	} else {
		req.EKPublic = b64(tpm.ekPKIX(s.t))
	}
	w := s.send("/agent/tpm/challenge", req, s.device)
	var ch tpmChallengeResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &ch) != nil || ch.ChallengeID == "" {
		s.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	secret, err := tpm.activate(unb64(s.t, ch.CredentialBlob), unb64(s.t, ch.EncryptedSecret))
	if err != nil {
		s.t.Fatalf("activate: %v", err)
	}
	return ch, secret
}

// proof builds the proof a device sends: tpm certifying key.
func (s *tpmServer) proof(tpm *simTPM, key *simKey, ch tpmChallengeResponse, secret []byte) tpmProofRequest {
	s.t.Helper()
	info, sig := tpm.certify(s.t, key, tpmCertifyData(s.agentID, ch.Nonce))
	return tpmProofRequest{ChallengeID: ch.ChallengeID, ActivatedSecret: b64(secret),
		KeyPublic: b64(key.public), CertifyInfo: b64(info), Signature: b64(sig)}
}

func (s *tpmServer) prove(req tpmProofRequest, wantCode int, wantStatus, wantReason string) {
	s.t.Helper()
	w := s.send("/agent/tpm/proof", req, s.device)
	if w.Code != wantCode {
		s.t.Fatalf("proof: %d %s, want %d", w.Code, w.Body, wantCode)
	}
	if wantCode != http.StatusOK {
		return
	}
	var got tpmProofResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Status != wantStatus || got.Reason != wantReason {
		s.t.Fatalf("proof answered %s, want %s %s", w.Body, wantStatus, wantReason)
	}
	if v := s.fleet(); v.Status != wantStatus || v.Reason != wantReason {
		s.t.Fatalf("fleet shows %+v, want %s %s", v, wantStatus, wantReason)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTPMAttestation(t *testing.T) {
	// Another TPM first: the simulator is one device at a time, so what this
	// one certified is taken before the next starts.
	other := openSimTPM(t)
	otherKey := other.createKey(t)
	otherAK := other.akPublic
	otherInfo := func(extra []byte) (info, sig []byte) { return other.certify(t, otherKey, extra) }
	otherCH := tpmCertifyData("agent-any", "nonce")
	foreignInfo, foreignSig := otherInfo(otherCH)
	other.close()

	tpm := openSimTPM(t)
	defer tpm.close()
	if string(tpm.akPublic) == string(otherAK) {
		t.Fatal("the two simulated TPMs are one and the same")
	}
	device := tpm.createKey(t)
	ca := newTestCA(t, "Test TPM Manufacturer")
	stranger := newTestCA(t, "Somebody Else")
	ekCert := ca.issueEK(t, tpm.ekKey(t))

	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(t.Context(), -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	var orgID string
	if err := db.Pool.QueryRow(t.Context(),
		`INSERT INTO organizations (name, slug) VALUES ('tpm-org', 'tpm-org') RETURNING id::text`).Scan(&orgID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	s := newTPMServer(t, db, orgID, device)

	if v := s.fleet(); v.Status != tpmStatusNotAvailable || v.Reason != tpmReasonNotReported {
		t.Fatalf("before any report: %+v", v)
	}

	// No roots configured: the key is in a TPM, the manufacturer is not checked.
	ch, secret := s.challenge(tpm, ekCert)
	s.prove(s.proof(tpm, device, ch, secret), http.StatusOK, tpmStatusUnverified, tpmReasonNoTrustedRoots)

	// The organization trusts a root: the recorded evidence is verified under
	// it, and is not once the root is another one or gone.
	s.setRoots(ca.pem(), http.StatusOK)
	if v := s.fleet(); v.Status != tpmStatusVerified || v.Reason != "" || !strings.Contains(v.Manufacturer, "Test TPM Manufacturer") {
		t.Fatalf("with the root: %+v", v)
	}
	s.setRoots(stranger.pem(), http.StatusOK)
	if v := s.fleet(); v.Status != tpmStatusUnverified || v.Reason != tpmReasonEKUntrusted {
		t.Fatalf("under another root: %+v", v)
	}
	s.setRoots("not a certificate", http.StatusBadRequest)
	s.setRoots(string(ekCert), http.StatusBadRequest)
	s.setRoots("", http.StatusOK)
	if v := s.fleet(); v.Status != tpmStatusUnverified || v.Reason != tpmReasonNoTrustedRoots {
		t.Fatalf("with no roots: %+v", v)
	}
	s.setRoots(ca.pem(), http.StatusOK)

	// A valid proof verifies; sending it again does not, and the record stays.
	ch, secret = s.challenge(tpm, ekCert)
	good := s.proof(tpm, device, ch, secret)
	s.prove(good, http.StatusOK, tpmStatusVerified, "")
	s.prove(good, http.StatusConflict, "", "")
	if v := s.fleet(); v.Status != tpmStatusVerified {
		t.Fatalf("after a replay: %+v", v)
	}

	// A certificate the trusted authority issued for something else is not an
	// endorsement certificate.
	for name, der := range map[string][]byte{
		"no extended key usage": ca.issue(t, tpm.ekKey(t), nil, nil),
		"a client certificate":  ca.issue(t, tpm.ekKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}),
	} {
		t.Log(name)
		ch, secret = s.challenge(tpm, der)
		s.prove(s.proof(tpm, device, ch, secret), http.StatusOK, tpmStatusUnverified, tpmReasonEKUntrusted)
	}

	// Without a certificate there is nothing to check the manufacturer by.
	ch, secret = s.challenge(tpm, nil)
	s.prove(s.proof(tpm, device, ch, secret), http.StatusOK, tpmStatusUnverified, tpmReasonNoEKCertificate)

	// A certification carrying another nonce.
	ch, secret = s.challenge(tpm, ekCert)
	stale := ch
	stale.Nonce = "another nonce"
	s.prove(s.proof(tpm, device, stale, secret), http.StatusOK, tpmStatusUnverified, tpmReasonProofInvalid)

	// A secret the TPM did not open.
	ch, _ = s.challenge(tpm, ekCert)
	s.prove(s.proof(tpm, device, ch, make([]byte, 32)), http.StatusOK, tpmStatusUnverified, tpmReasonActivationFailed)

	// A challenge that has expired.
	ch, secret = s.challenge(tpm, ekCert)
	if _, err := db.Pool.Exec(orgctx.With(t.Context(), orgctx.Org{ID: orgID}), `UPDATE enrolled_agents
		SET tpm_challenge = jsonb_set(tpm_challenge, '{expires_at}', '"2000-01-01T00:00:00Z"')
		WHERE agent_id = $1 AND org_id = $2`, s.agentID, orgID); err != nil {
		t.Fatal(err)
	}
	s.prove(s.proof(tpm, device, ch, secret), http.StatusConflict, "", "")

	// A key in another TPM: its certification is not signed by this TPM's
	// attestation key, and its attestation key cannot open this EK's credential.
	ch, secret = s.challenge(tpm, ekCert)
	req := s.proof(tpm, device, ch, secret)
	req.KeyPublic, req.CertifyInfo, req.Signature = b64(otherKey.public), b64(foreignInfo), b64(foreignSig)
	s.prove(req, http.StatusOK, tpmStatusUnverified, tpmReasonProofInvalid)
	w := s.send("/agent/tpm/challenge", tpmChallengeRequest{AKPublic: b64(otherAK), EKCertificate: b64(ekCert)}, device)
	var cross tpmChallengeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &cross); err != nil || w.Code != http.StatusOK {
		t.Fatalf("challenge for a foreign attestation key: %d %s", w.Code, w.Body)
	}
	if _, err := tpm.activate(unb64(t, cross.CredentialBlob), unb64(t, cross.EncryptedSecret)); err == nil {
		t.Fatal("a TPM opened a credential made for an attestation key it does not hold")
	}

	// Another key of this TPM, truly certified, is not the device's key.
	second := tpm.createKey(t)
	ch, secret = s.challenge(tpm, ekCert)
	s.prove(s.proof(tpm, second, ch, secret), http.StatusOK, tpmStatusUnverified, tpmReasonKeyMismatch)

	// A software key claiming to be in the TPM. The TPM will not sign a
	// statement about it with a restricted key, and the software key's own
	// signature over one is not the attestation key's.
	software := newSoftwareKey(t)
	s2 := *s
	s2.device = software
	if _, err := db.Pool.Exec(orgctx.With(t.Context(), orgctx.Org{ID: orgID}),
		`UPDATE enrolled_agents SET device_public_key = $3 WHERE agent_id = $1 AND org_id = $2`,
		s.agentID, orgID, software.publicKeyBase64(t)); err != nil {
		t.Fatal(err)
	}
	ch, secret = s2.challenge(tpm, ekCert)
	forged := forgeAttest(t, software.public, tpmCertifyData(s.agentID, ch.Nonce))
	if _, err := tpm.signWithAK(forged); err == nil {
		t.Fatal("the restricted attestation key signed a forged attestation")
	}
	s2.prove(tpmProofRequest{ChallengeID: ch.ChallengeID, ActivatedSecret: b64(secret),
		KeyPublic: b64(software.public), CertifyInfo: b64(forged), Signature: b64(software.sign(t, forged))},
		http.StatusOK, tpmStatusUnverified, tpmReasonProofInvalid)

	// An attestation key that is not restricted would have signed it: refused.
	w = s2.send("/agent/tpm/challenge", tpmChallengeRequest{AKPublic: b64(tpm.createKey(t).public), EKCertificate: b64(ekCert)}, software)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("an unrestricted attestation key: %d %s", w.Code, w.Body)
	}

	// Saying why there is nothing to attest.
	for reason, status := range map[string]string{
		tpmReasonNoTPM: tpmStatusNotAvailable, tpmReasonKeyNotInTPM: tpmStatusUnverified, tpmReasonTPMError: tpmStatusUnverified,
	} {
		if w := s2.send("/agent/tpm/challenge", tpmChallengeRequest{Unavailable: reason}, software); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", reason, w.Code, w.Body)
		}
		if v := s2.fleet(); v.Status != status || v.Reason != reason {
			t.Errorf("%s shows as %+v", reason, v)
		}
	}
	if w := s2.send("/agent/tpm/challenge", tpmChallengeRequest{Unavailable: "verified"}, software); w.Code != http.StatusBadRequest {
		t.Errorf("a made-up reason: %d %s", w.Code, w.Body)
	}

	// The device key's signature is required, and nothing is refused because
	// of an attestation: the report route does not read it.
	if w := s2.send("/agent/tpm/challenge", tpmChallengeRequest{Unavailable: tpmReasonNoTPM}, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("unsigned: %d %s", w.Code, w.Body)
	}
	if w := s2.send("/agent/report", map[string]any{"results": []any{}}, software); w.Code != http.StatusAccepted {
		t.Errorf("report after a failed attestation: %d %s", w.Code, w.Body)
	}

	// A challenge belongs to one device of one organization, and of several
	// answers at once one is taken.
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, &config.Config{})
	octx := orgctx.With(t.Context(), orgctx.Org{ID: orgID})
	ch, _ = s2.challenge(tpm, ekCert)
	if _, _, ok, err := h.takeTPMChallenge(octx, "agent-other", ch.ChallengeID); ok || err != nil {
		t.Errorf("another device took the challenge: %t %v", ok, err)
	}
	if _, _, ok, err := h.takeTPMChallenge(orgctx.With(t.Context(), orgctx.Org{ID: uuid.NewString()}),
		s.agentID, ch.ChallengeID); ok || err != nil {
		t.Errorf("another organization took the challenge: %t %v", ok, err)
	}
	var taken atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _, ok, err := h.takeTPMChallenge(octx, s.agentID, ch.ChallengeID)
			if err != nil {
				t.Errorf("take: %v", err)
			}
			if ok {
				taken.Add(1)
			}
		})
	}
	wg.Wait()
	if n := taken.Load(); n != 1 {
		t.Errorf("one challenge was taken %d times", n)
	}

	// A result reached for a key that an enrolment has since replaced is not
	// recorded for the new one.
	proven := tpmEvidence{KeyProven: true, EKCertificate: b64(ekCert)}
	if ok, err := h.recordTPMEvidence(octx, s.agentID, device.publicKeyBase64(t), proven); ok || err != nil {
		t.Errorf("recorded for a replaced key: %t %v", ok, err)
	}
	if v := s.fleet(); v.Status == tpmStatusVerified {
		t.Errorf("a replaced key's result shows for the new key: %+v", v)
	}
	if ok, err := h.recordTPMEvidence(octx, s.agentID, software.publicKeyBase64(t), proven); !ok || err != nil {
		t.Errorf("not recorded for the current key: %t %v", ok, err)
	}

	// A new enrolment takes the record with the old key.
	h.setAgentDeviceKey(orgctx.With(t.Context(), orgctx.Org{ID: orgID}), s.agentID,
		&deviceKeyRequest{PublicKey: device.publicKeyBase64(t), Kind: "tpm"})
	if v := s.fleet(); v.Reason != tpmReasonNotReported {
		t.Errorf("after enrolling again: %+v", v)
	}

	// With no key on record there is nothing to attest.
	if _, err := db.Pool.Exec(orgctx.With(t.Context(), orgctx.Org{ID: orgID}),
		`UPDATE enrolled_agents SET device_public_key = NULL WHERE agent_id = $1 AND org_id = $2`, s.agentID, orgID); err != nil {
		t.Fatal(err)
	}
	if w := s.send("/agent/tpm/challenge", tpmChallengeRequest{Unavailable: tpmReasonNoTPM}, device); w.Code != http.StatusConflict {
		t.Errorf("no device key: %d %s", w.Code, w.Body)
	}
}
