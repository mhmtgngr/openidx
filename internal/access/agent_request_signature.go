package access

import (
	"context"
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logsafe"
)

// Signed agent requests.
//
// WHICH ROUTES. A device whose key the server holds signs its reports, its
// command results and its diagnostics, always: every agent that has a key
// signs those. The other routes that carry the device's credential accept a
// request without a signature until the device sends one there that verifies.
// That is recorded on its row (device_signs_requests_at, migration 281), and
// from then on every route needs a signature.
//
// WHAT TAKES THE RECORD BACK. Only the device key or an enrolment. An agent
// says signs_requests in its reports, which are always signed; one that does
// not say so is an older agent, put back by a rollback, and it is served as
// before. Whoever holds only the token can do neither: that is the point of
// the record, since a server that took an unsigned request from such a caller
// as the sign of an old agent would protect nothing.
//
// REPLAY. A signature is accepted once within its five minutes. The used ones
// are rows in PostgreSQL and not keys in Redis: every agent route already
// needs PostgreSQL to check the token, so this adds nothing that can fail on
// its own. A Redis cache would have to choose, when Redis is away, between
// refusing the whole fleet and accepting replays. The cost is one insert per
// signed request, a few a minute for each device. When the insert fails, the
// request is refused with 503 and the agent tries again on its next cycle.

const (
	// agentSignatureKept is how long a used signature is remembered. One can
	// be valid for twice agentSignatureWindow, from a device whose clock runs
	// ahead by all of it; the rest allows for the servers' own clocks.
	agentSignatureKept = 3 * agentSignatureWindow
	// maxAgentSmallBody bounds a body read only to check its signature.
	maxAgentSmallBody = 64 << 10
	// ctxAgentRequestSigned is set in the gin context of a request whose
	// signature verified.
	ctxAgentRequestSigned = "agent_request_signed"
)

var errDeviceSignatureReplayed = errors.New("this signed request was already used")

// signedRequestTarget is the path a request's signature covers, with the query
// when there is one.
func signedRequestTarget(u *url.URL) string {
	if u.RawQuery == "" {
		return u.Path
	}
	return u.Path + "?" + u.RawQuery
}

// agentSignatureID names a signature that has verified. It is the R of the
// ECDSA pair and not the bytes that were sent: (R, S) and (R, -S) both verify,
// so a captured signature can be rewritten into a second one that differs in
// S alone. R is new in every signature the key makes.
func agentSignatureID(sigHeader string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigHeader))
	if err != nil {
		return "", err
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return "", err
	}
	return hex.EncodeToString(sig.R.Bytes()), nil
}

// spendSignature records a verified signature as used, and reports
// errDeviceSignatureReplayed when it already was, on whichever replica. It
// removes the device's expired records on the way.
func (h *AgentAPIHandler) spendSignature(ctx context.Context, agentID, sigHeader string) error {
	id, err := agentSignatureID(sigHeader)
	if err != nil {
		return err
	}
	tag, err := h.db.Pool.Exec(ctx, `
		WITH expired AS (
			DELETE FROM agent_request_signatures
			 WHERE agent_id = $1 AND org_id = $2 AND signature_id IN (
				SELECT signature_id FROM agent_request_signatures
				 WHERE agent_id = $1 AND org_id = $2 AND expires_at < NOW()
				   FOR UPDATE SKIP LOCKED))
		INSERT INTO agent_request_signatures (agent_id, org_id, signature_id, expires_at)
		VALUES ($1, $2, $3, NOW() + make_interval(secs => $4))
		ON CONFLICT DO NOTHING`,
		agentID, orgIDFrom(ctx), id, agentSignatureKept.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errDeviceSignatureReplayed
	}
	return nil
}

// requireDeviceSignature checks the signature of a request to a route that
// every agent with a key signs. It answers and reports false when the request
// must be refused.
func (h *AgentAPIHandler) requireDeviceSignature(c *gin.Context, agentID string, body []byte) bool {
	return h.checkDeviceSignature(c, agentID, body, true)
}

// requireSignatureOnceShown does the same for a route older agents do not
// sign: a signature is needed once the device has sent one there.
func (h *AgentAPIHandler) requireSignatureOnceShown(c *gin.Context, agentID string, body []byte) bool {
	return h.checkDeviceSignature(c, agentID, body, false)
}

// signatureChecker is the agent handler, or one made for the check where a
// surface was built without it: a missing handler must not mean no check.
func signatureChecker(h *AgentAPIHandler, logger *zap.Logger, db *database.PostgresDB) *AgentAPIHandler {
	if h != nil {
		return h
	}
	return NewAgentAPIHandler(logger, db, nil, nil)
}

func (h *AgentAPIHandler) checkDeviceSignature(c *gin.Context, agentID string, body []byte, always bool) bool {
	if h.db == nil || h.db.Pool == nil {
		return true
	}
	ctx := c.Request.Context()
	pub, signsAll, err := h.agentDeviceKey(ctx, agentID)
	if err != nil {
		h.logger.Error("device key lookup failed; refusing the request",
			logsafe.String("agent_id", agentID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read the device"})
		return false
	}
	if pub == nil {
		return true // no key on record: the token is the credential, as before
	}
	refusal, err := h.verifyAndSpend(ctx, c.Request, pub, agentID, body)
	if err != nil {
		h.logger.Error("could not record a request's signature; refusing the request",
			logsafe.String("agent_id", agentID), zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "could not check the request's signature; try again"})
		return false
	}
	if refusal == nil {
		c.Set(ctxAgentRequestSigned, true)
		if !always && !signsAll {
			h.recordSignsRequests(ctx, agentID, true)
		}
		return true
	}
	if !always && !signsAll {
		// The token alone still serves this device here, so a signature that
		// does not verify is worth what none is.
		return true
	}
	code := "device_signature_invalid"
	switch {
	case errors.Is(refusal, errDeviceSignatureMissing):
		code = "device_signature_required"
	case errors.Is(refusal, errDeviceSignatureReplayed):
		code = "device_signature_replayed"
	}
	action := "agent.request_refused"
	if always {
		action = "agent.report_refused"
	}
	h.logAuditEvent(action, agentID, "denied", refusal.Error())
	h.logAuditEventToDB(ctx, action, agentID, "denied", refusal.Error())
	c.JSON(http.StatusUnauthorized, gin.H{"error": refusal.Error(), "code": code})
	return false
}

// verifyAndSpend returns why the request's signature is refused, nil when it
// is good; err is a failure to tell.
func (h *AgentAPIHandler) verifyAndSpend(ctx context.Context, r *http.Request, pub *ecdsa.PublicKey, agentID string, body []byte) (refusal, err error) {
	sig := r.Header.Get(headerAgentKeySignature)
	if refusal := verifyAgentRequestSignature(pub, r.Method, signedRequestTarget(r.URL), agentID, body,
		r.Header.Get(headerAgentKeyTimestamp), sig, time.Now()); refusal != nil {
		return refusal, nil
	}
	if err := h.spendSignature(ctx, agentID, sig); err != nil {
		if errors.Is(err, errDeviceSignatureReplayed) {
			return err, nil
		}
		return nil, err
	}
	return nil, nil
}

// recordSignsRequests notes that the device signs every request, or that it no
// longer does. Both follow a request the device key signed. A failure is
// logged and the request goes on: the next one says the same again.
func (h *AgentAPIHandler) recordSignsRequests(ctx context.Context, agentID string, signs bool) {
	if h.db == nil || h.db.Pool == nil {
		return
	}
	tag, err := h.db.Pool.Exec(ctx, `
		UPDATE enrolled_agents
		   SET device_signs_requests_at = CASE WHEN $3 THEN NOW() END
		 WHERE agent_id = $1 AND org_id = $2 AND (device_signs_requests_at IS NOT NULL) <> $3`,
		agentID, orgIDFrom(ctx), signs)
	if err != nil {
		h.logger.Warn("could not record whether the device signs its requests",
			logsafe.String("agent_id", agentID), zap.Error(err))
		return
	}
	if tag.RowsAffected() == 0 {
		return
	}
	action, detail := "agent.signs_requests", "every route now needs the device's signature"
	if !signs {
		action, detail = "agent.signs_reports_only",
			"the device runs an older agent; only its reports, command results and diagnostics need its signature"
	}
	h.logAuditEvent(action, agentID, "success", detail)
	h.logAuditEventToDB(ctx, action, agentID, "success", detail)
}
