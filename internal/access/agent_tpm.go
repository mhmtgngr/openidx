package access

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// TPM 2.0 attestation of the device key, observed.
//
// An agent whose device key is in a TPM proves it in two requests, both signed
// with that key. First it names its TPM's endorsement key (with the
// manufacturer's certificate when the TPM has one) and a new attestation key;
// the server answers with a credential only that TPM can open, and a nonce.
// Then the agent returns the opened secret and the attestation key's
// certification of the device key, carrying the nonce. A challenge is used
// once.
//
// NOTHING IS REFUSED BECAUSE OF THE RESULT. It is recorded and shown in Agent
// Fleet. Whether the endorsement certificate chains to a manufacturer the
// organization trusts is decided when it is shown, against the roots
// configured then, so removing a root takes "verified" away at once.

const (
	tpmStatusVerified     = "verified"
	tpmStatusUnverified   = "unverified"
	tpmStatusNotAvailable = "not_available"

	// Why a result is not "verified".
	tpmReasonNotReported      = "not_reported"
	tpmReasonNoTPM            = "no_tpm"
	tpmReasonKeyNotInTPM      = "key_not_in_tpm"
	tpmReasonTPMError         = "tpm_error"
	tpmReasonActivationFailed = "activation_failed"
	tpmReasonProofInvalid     = "proof_invalid"
	tpmReasonKeyMismatch      = "key_mismatch"
	tpmReasonKeyAttributes    = "key_attributes"
	tpmReasonNoTrustedRoots   = "no_trusted_roots"
	tpmReasonNoEKCertificate  = "no_ek_certificate"
	tpmReasonEKUntrusted      = "ek_chain_untrusted"
	tpmReasonRootsUnreadable  = "roots_unreadable"

	agentTPMChallengeTTL = 5 * time.Minute
	maxAgentTPMBody      = 32 << 10
)

// tpmChallengeRequest opens an attestation, or says why there is none.
type tpmChallengeRequest struct {
	Unavailable   string `json:"unavailable,omitempty"`
	EKCertificate string `json:"ek_certificate,omitempty"`
	EKPublic      string `json:"ek_public,omitempty"`
	AKPublic      string `json:"ak_public,omitempty"`
}

type tpmChallengeResponse struct {
	ChallengeID     string `json:"challenge_id,omitempty"`
	CredentialBlob  string `json:"credential_blob,omitempty"`
	EncryptedSecret string `json:"encrypted_secret,omitempty"`
	Nonce           string `json:"nonce,omitempty"`
}

type tpmProofRequest struct {
	ChallengeID     string `json:"challenge_id"`
	ActivatedSecret string `json:"activated_secret"`
	KeyPublic       string `json:"key_public"`
	CertifyInfo     string `json:"certify_info"`
	Signature       string `json:"signature"`
}

type tpmProofResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// tpmChallenge is the pending challenge on a device's row.
type tpmChallenge struct {
	ID            string    `json:"id"`
	Nonce         string    `json:"nonce"`
	SecretHash    string    `json:"secret_hash"`
	AKPublic      string    `json:"ak_public"`
	EKCertificate string    `json:"ek_certificate,omitempty"`
	EKSHA256      string    `json:"ek_sha256"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// tpmEvidence is what the server recorded of a device's last attestation.
type tpmEvidence struct {
	// KeyProven: the certification of the device key held.
	KeyProven     bool      `json:"key_proven"`
	Reason        string    `json:"reason,omitempty"`
	EKCertificate string    `json:"ek_certificate,omitempty"`
	EKSHA256      string    `json:"ek_sha256,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

// tpmView is what Agent Fleet shows.
type tpmView struct {
	Status       string     `json:"status"`
	Reason       string     `json:"reason,omitempty"`
	Manufacturer string     `json:"manufacturer,omitempty"`
	CheckedAt    *time.Time `json:"checked_at,omitempty"`
}

// viewTPMEvidence judges stored evidence against the roots trusted now.
// rootsErr is a failure to read them, which verifies nothing.
func viewTPMEvidence(raw []byte, roots ekRoots, rootsErr error) tpmView {
	var ev tpmEvidence
	if len(raw) == 0 || json.Unmarshal(raw, &ev) != nil {
		return tpmView{Status: tpmStatusNotAvailable, Reason: tpmReasonNotReported}
	}
	v := tpmView{Status: tpmStatusUnverified, Reason: ev.Reason, CheckedAt: &ev.CheckedAt}
	if !ev.KeyProven {
		if ev.Reason == tpmReasonNoTPM {
			v.Status = tpmStatusNotAvailable
		}
		return v
	}
	if rootsErr != nil {
		v.Reason = tpmReasonRootsUnreadable
		return v
	}
	if roots.count == 0 {
		v.Reason = tpmReasonNoTrustedRoots
		return v
	}
	if ev.EKCertificate == "" {
		v.Reason = tpmReasonNoEKCertificate
		return v
	}
	v.Reason = tpmReasonEKUntrusted
	der, err := base64.StdEncoding.DecodeString(ev.EKCertificate)
	if err != nil {
		return v
	}
	cert, err := parseEKCertificate(der)
	if err != nil || verifyEKCertificate(cert, roots) != nil {
		return v
	}
	v.Status, v.Reason, v.Manufacturer = tpmStatusVerified, "", cert.Issuer.String()
	return v
}

// ekRootsBundle is the organization's PEM bundle, "" when it has set none.
func (h *AgentAPIHandler) ekRootsBundle(ctx context.Context, orgID string) (string, error) {
	var bundle string
	err := h.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(tpm_ek_roots, '') FROM org_agent_settings WHERE org_id = $1`, orgID).Scan(&bundle)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return bundle, err
}

func (h *AgentAPIHandler) saveEKRoots(ctx context.Context, orgID, bundle string) error {
	_, err := h.db.Pool.Exec(ctx,
		`UPDATE org_agent_settings SET tpm_ek_roots = NULLIF($2, '') WHERE org_id = $1`, orgID, bundle)
	return err
}

// agentTPMRequest authenticates one of the two attestation requests and reads
// its body into out. Both need a device key on record and its signature.
func (h *AgentAPIHandler) agentTPMRequest(c *gin.Context, out any) (agentID string, ok bool) {
	agentID, ok = h.requireEnrolledAgent(c)
	if !ok {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxAgentTPMBody+1))
	if err != nil || len(body) > maxAgentTPMBody {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read body"})
		return "", false
	}
	if !h.requireDeviceSignature(c, agentID, body) {
		return "", false
	}
	if json.Unmarshal(body, out) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to parse body"})
		return "", false
	}
	// Without a key on record the signature check above let the request by,
	// and there is nothing to attest.
	if !c.GetBool(ctxAgentRequestSigned) {
		c.JSON(http.StatusConflict, gin.H{"error": "this device has no device key on record",
			"code": "no_device_key"})
		return "", false
	}
	return agentID, true
}

// recordTPMEvidence writes a device's result and drops its pending challenge.
// With deviceKey, the stored key the result is about, it writes only while
// that is still the device's key: an enrolment can replace it meanwhile.
// recorded is false when nothing was written.
func (h *AgentAPIHandler) recordTPMEvidence(ctx context.Context, agentID, deviceKey string, ev tpmEvidence) (recorded bool, err error) {
	ev.CheckedAt = time.Now().UTC()
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	tag, err := h.db.Pool.Exec(ctx, `
		UPDATE enrolled_agents SET tpm_attestation = $3, tpm_challenge = NULL
		 WHERE agent_id = $1 AND org_id = $2 AND ($4 = '' OR device_public_key = $4)`,
		agentID, orgIDFrom(ctx), string(raw), deviceKey)
	return err == nil && tag.RowsAffected() == 1, err
}

func (h *AgentAPIHandler) tpmStoreFailed(c *gin.Context, agentID string, err error) {
	h.logger.Error("could not record the TPM attestation",
		logsafe.String("agent_id", agentID), zap.Error(err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to record the attestation"})
}

// HandleTPMChallenge is POST /agent/tpm/challenge.
func (h *AgentAPIHandler) HandleTPMChallenge(c *gin.Context) {
	var req tpmChallengeRequest
	agentID, ok := h.agentTPMRequest(c, &req)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	if req.Unavailable != "" {
		switch req.Unavailable {
		case tpmReasonNoTPM, tpmReasonKeyNotInTPM, tpmReasonTPMError:
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "unknown reason"})
			return
		}
		if _, err := h.recordTPMEvidence(ctx, agentID, "", tpmEvidence{Reason: req.Unavailable}); err != nil {
			h.tpmStoreFailed(c, agentID, err)
			return
		}
		c.JSON(http.StatusOK, tpmChallengeResponse{})
		return
	}

	refuse := func(msg string) {
		if _, err := h.recordTPMEvidence(ctx, agentID, "", tpmEvidence{Reason: tpmReasonProofInvalid}); err != nil {
			h.tpmStoreFailed(c, agentID, err)
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": msg, "code": "tpm_attestation_invalid"})
	}
	akRaw, err := decodeBounded(req.AKPublic, maxTPMStructure)
	if err != nil {
		refuse("ak_public cannot be read")
		return
	}
	ak, _, err := parseAttestationKey(akRaw)
	if err != nil {
		refuse("ak_public is not an attestation key")
		return
	}
	challenge := tpmChallenge{ID: uuid.NewString(), AKPublic: req.AKPublic,
		ExpiresAt: time.Now().Add(agentTPMChallengeTTL).UTC()}
	// With a certificate, the credential is made to the key in it: that is
	// what ties the manufacturer's word to the TPM answering.
	var ek crypto.PublicKey
	if req.EKCertificate != "" {
		der, err := decodeBounded(req.EKCertificate, maxEKCertificate)
		if err != nil {
			refuse("ek_certificate cannot be read")
			return
		}
		cert, err := parseEKCertificate(der)
		if err != nil {
			refuse("ek_certificate cannot be read")
			return
		}
		ek, challenge.EKCertificate = cert.PublicKey, base64.StdEncoding.EncodeToString(cert.Raw)
	} else {
		der, err := decodeBounded(req.EKPublic, maxTPMStructure)
		if err != nil {
			refuse("ek_public cannot be read")
			return
		}
		if ek, err = x509.ParsePKIXPublicKey(der); err != nil {
			refuse("ek_public cannot be read")
			return
		}
	}
	random := make([]byte, 64)
	if _, err := rand.Read(random); err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	secret, nonce := random[:32], base64.StdEncoding.EncodeToString(random[32:])
	blob, encrypted, err := makeTPMCredential(rand.Reader, ek, ak, secret)
	if err != nil {
		refuse("the endorsement key is not one this server can use")
		return
	}
	ekDER, err := x509.MarshalPKIXPublicKey(ek)
	if err != nil {
		refuse("the endorsement key is not one this server can use")
		return
	}
	ekSum, secretSum := sha256.Sum256(ekDER), sha256.Sum256(secret)
	challenge.Nonce = nonce
	challenge.SecretHash = hex.EncodeToString(secretSum[:])
	challenge.EKSHA256 = hex.EncodeToString(ekSum[:])
	raw, err := json.Marshal(challenge)
	if err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	// One challenge is pending at a time: a new one replaces it.
	if _, err := h.db.Pool.Exec(ctx,
		`UPDATE enrolled_agents SET tpm_challenge = $3 WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgIDFrom(ctx), string(raw)); err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	c.JSON(http.StatusOK, tpmChallengeResponse{
		ChallengeID:     challenge.ID,
		CredentialBlob:  base64.StdEncoding.EncodeToString(blob),
		EncryptedSecret: base64.StdEncoding.EncodeToString(encrypted),
		Nonce:           nonce,
	})
}

// takeTPMChallenge removes the named pending challenge and returns it, so it
// can be answered once, with the device key stored at that moment. ok is false
// when the device has no such challenge.
func (h *AgentAPIHandler) takeTPMChallenge(ctx context.Context, agentID, id string) (ch tpmChallenge, deviceKey string, ok bool, err error) {
	var raw []byte
	err = h.db.Pool.QueryRow(ctx, `
		WITH pending AS (
			SELECT agent_id, tpm_challenge, device_public_key FROM enrolled_agents
			 WHERE agent_id = $1 AND org_id = $2 AND tpm_challenge->>'id' = $3
			   FOR UPDATE)
		UPDATE enrolled_agents e SET tpm_challenge = NULL
		  FROM pending
		 WHERE e.agent_id = pending.agent_id AND e.org_id = $2
		RETURNING pending.tpm_challenge, COALESCE(pending.device_public_key, '')`,
		agentID, orgIDFrom(ctx), id).Scan(&raw, &deviceKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return ch, "", false, nil
	}
	if err != nil {
		return ch, "", false, err
	}
	if err := json.Unmarshal(raw, &ch); err != nil {
		return ch, "", false, err
	}
	return ch, deviceKey, time.Now().Before(ch.ExpiresAt), nil
}

// HandleTPMProof is POST /agent/tpm/proof.
func (h *AgentAPIHandler) HandleTPMProof(c *gin.Context) {
	var req tpmProofRequest
	agentID, ok := h.agentTPMRequest(c, &req)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	unknown := func() {
		c.JSON(http.StatusConflict, gin.H{"error": "no such challenge: it was used, replaced or has expired",
			"code": "tpm_challenge_unknown"})
	}
	challenge, storedKey, ok, err := h.takeTPMChallenge(ctx, agentID, req.ChallengeID)
	if err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	if !ok || storedKey == "" {
		unknown()
		return
	}
	deviceKey, _, err := parseDeviceKey(deviceKeyRequest{PublicKey: storedKey, Kind: "tpm"})
	if err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}

	reason, cause := func() (string, error) {
		secret, err := decodeBounded(req.ActivatedSecret, 64)
		if err != nil {
			return tpmReasonActivationFailed, err
		}
		sum := sha256.Sum256(secret)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(challenge.SecretHash)) != 1 {
			return tpmReasonActivationFailed, errors.New("the credential was not opened")
		}
		var parts [4][]byte
		for i, s := range []string{challenge.AKPublic, req.KeyPublic, req.CertifyInfo, req.Signature} {
			if parts[i], err = decodeBounded(s, maxTPMStructure); err != nil {
				return tpmReasonProofInvalid, err
			}
		}
		_, ak, err := parseAttestationKey(parts[0])
		if err != nil {
			return tpmReasonProofInvalid, err
		}
		return verifyKeyCertification(ak, deviceKey, tpmCertifyData(agentID, challenge.Nonce),
			parts[1], parts[2], parts[3])
	}()

	ev := tpmEvidence{KeyProven: cause == nil, Reason: reason}
	if cause == nil {
		ev.EKCertificate, ev.EKSHA256 = challenge.EKCertificate, challenge.EKSHA256
	}
	recorded, err := h.recordTPMEvidence(ctx, agentID, storedKey, ev)
	if err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	if !recorded {
		unknown()
		return
	}
	if cause != nil {
		h.logAuditEvent("agent.tpm_attestation_failed", agentID, "denied", reason)
		h.logAuditEventToDB(ctx, "agent.tpm_attestation_failed", agentID, "denied", reason)
	} else {
		h.logAuditEvent("agent.tpm_attested", agentID, "success", "ek_sha256="+challenge.EKSHA256)
		h.logAuditEventToDB(ctx, "agent.tpm_attested", agentID, "success", "ek_sha256="+challenge.EKSHA256)
	}
	bundle, rootsErr := h.ekRootsBundle(ctx, orgIDFrom(ctx))
	var roots ekRoots
	if rootsErr == nil {
		roots, rootsErr = parseEKRoots(bundle)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		h.tpmStoreFailed(c, agentID, err)
		return
	}
	view := viewTPMEvidence(raw, roots, rootsErr)
	c.JSON(http.StatusOK, tpmProofResponse{Status: view.Status, Reason: view.Reason})
}
