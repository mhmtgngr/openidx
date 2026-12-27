package access

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/stepup"
)

// An organization's rules for staff remote support.
//
// The operator used to choose, per session, whether the person at the device
// had to allow it, and the default was no. Now the organization chooses and
// the default is yes. A session without consent (an unattended server) is an
// administrator's to start: with a reason, and a second factor proved just now
// whatever STEPUP_GATE says.
//
// Recording is the broker's, as for vendor sessions, whenever recording storage
// is configured. An organization can also require it, and then a session that
// cannot be recorded does not start.

type remoteSupportPolicy struct {
	ConsentRequired   bool `json:"consent_required"`
	RecordingRequired bool `json:"recording_required"`
}

func (h *RemoteSupportHandler) policyFor(ctx context.Context, orgID string) (remoteSupportPolicy, error) {
	p := remoteSupportPolicy{ConsentRequired: true}
	err := h.db.Pool.QueryRow(ctx, `
		SELECT consent_required, recording_required FROM remote_support_policies WHERE org_id = $1::uuid`,
		orgID).Scan(&p.ConsentRequired, &p.RecordingRequired)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return p, err
}

// Why a session cannot be recorded.
const (
	recordingNotConfigured = "recording_unavailable"
	recordingKeyMissing    = "recording_key_missing"
)

// recordingProblem is empty when the broker can record a session.
func (h *RemoteSupportHandler) recordingProblem() string {
	switch {
	case h.recordingStore == nil:
		return recordingNotConfigured
	case h.recordingUnencrypted:
		return recordingKeyMissing
	}
	return ""
}

// refuseUnencryptedRecording marks recording storage that would hold screens
// in plain text in production: no session is recorded to it, and none that has
// to be recorded starts.
func (h *RemoteSupportHandler) refuseUnencryptedRecording() { h.recordingUnencrypted = true }

func recordingRefusal(code string) gin.H {
	msg := "session recording is not configured on this server: set RECORDINGS_STORAGE_PATH or the RECORDINGS_S3_* settings"
	if code == recordingKeyMissing {
		msg = "session recordings would be stored unencrypted: set RECORDINGS_ENCRYPTION_KEY"
	}
	return gin.H{"error": msg, "code": code}
}

// SetUnattendedGate installs the check an unattended session passes: it writes
// the refusal and returns false, or returns true.
func (h *RemoteSupportHandler) SetUnattendedGate(gate func(*gin.Context) bool) {
	h.unattendedGate = gate
}

// unattendedSupportAllowed is that check. An API key or a service account
// cannot prove a second factor, so it cannot start one either.
func (s *Service) unattendedSupportAllowed(c *gin.Context) bool {
	if s.config != nil && s.config.DevAdminBypass {
		return true
	}
	if callerTierRank(pamCallerRoles(c), false) < quickLinkRank("admin") {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "only an administrator can start a session without asking the person at the device",
			"code":  "unattended_not_allowed"})
		return false
	}
	caller := stepUpCaller(c)
	if caller.IsMachine() {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "a session without consent has to be started by a signed-in person",
			"code":  "unattended_not_allowed"})
		return false
	}
	return s.freshFactor(c, stepup.ModeEnforce, "remote_support.start_unattended")
}

// startTerms are the conditions a staff session starts under.
type startTerms struct {
	consent         bool
	unattended      bool // the organization asks for consent and this session goes without
	transport       string
	serverRecording bool
	browserRecord   bool // Android: its agent cannot send the broker frames
}

// resolveStartTerms applies the organization's policy to a start request. It
// answers the request itself and returns false when the session may not start.
func (h *RemoteSupportHandler) resolveStartTerms(c *gin.Context, orgID, platform string, req *startSessionRequest) (startTerms, bool) {
	policy, err := h.policyFor(c.Request.Context(), orgID)
	if err != nil {
		h.logger.Error("could not read the remote support policy", zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "could not read the remote support policy"})
		return startTerms{}, false
	}

	t := startTerms{consent: policy.ConsentRequired}
	if req.ConsentRequired != nil {
		t.consent = *req.ConsentRequired
	}
	if policy.ConsentRequired && !t.consent {
		t.unattended = true
		deny := func(why string) {
			h.audit(c.Request.Context(), "remote_support.unattended_denied", req.AgentID, "failure",
				"user="+getUserID(c)+" reason="+why)
		}
		if strings.TrimSpace(req.Notes) == "" {
			deny("no_reason")
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "a session without the consent of the person at the device needs a reason in notes",
				"code":  "reason_required"})
			return startTerms{}, false
		}
		if h.unattendedGate == nil || !h.unattendedGate(c) {
			deny("not_allowed")
			if !c.IsAborted() {
				c.JSON(http.StatusForbidden, gin.H{"error": "sessions without consent are not available", "code": "unattended_not_allowed"})
			}
			return startTerms{}, false
		}
	}

	t.transport = strings.ToLower(strings.TrimSpace(req.Transport))
	if t.transport != "" && t.transport != "webrtc" && t.transport != "relay" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "transport must be 'webrtc' or 'relay'"})
		return startTerms{}, false
	}
	problem := h.recordingProblem()
	if problem != "" && (policy.RecordingRequired || problem == recordingKeyMissing) {
		c.JSON(http.StatusServiceUnavailable, recordingRefusal(problem))
		return startTerms{}, false
	}
	switch {
	case platform == "android":
		// Its agent speaks WebRTC only, so the operator's browser records.
		t.transport = "webrtc"
		t.browserRecord = problem == ""
	case problem == "":
		if t.transport == "webrtc" {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "sessions are recorded on the server, which needs the relay connection (Chrome or Edge)",
				"code":  "relay_required"})
			return startTerms{}, false
		}
		t.transport, t.serverRecording = "relay", true
	case t.transport == "":
		t.transport = defaultRemoteSupportTransport()
	}
	return t, true
}

// HandleGetSupportPolicy — GET /remote-support/policy.
func (h *RemoteSupportHandler) HandleGetSupportPolicy(c *gin.Context) {
	org := remoteSupportOrg(c)
	if org == "" || h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}
	p, err := h.policyFor(c.Request.Context(), org)
	if err != nil {
		h.logger.Error("could not read the remote support policy", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not read the remote support policy"})
		return
	}
	h.writePolicy(c, p)
}

func (h *RemoteSupportHandler) writePolicy(c *gin.Context, p remoteSupportPolicy) {
	c.JSON(http.StatusOK, gin.H{
		"consent_required":   p.ConsentRequired,
		"recording_required": p.RecordingRequired,
		"recording_problem":  h.recordingProblem(),
	})
}

// HandleSetSupportPolicy — PUT /remote-support/policy. Both fields are asked
// for: leaving one out must not turn it off.
func (h *RemoteSupportHandler) HandleSetSupportPolicy(c *gin.Context) {
	var req struct {
		ConsentRequired   *bool `json:"consent_required" binding:"required"`
		RecordingRequired *bool `json:"recording_required" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "consent_required and recording_required are both needed"})
		return
	}
	org := remoteSupportOrg(c)
	if org == "" || h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}
	p := remoteSupportPolicy{ConsentRequired: *req.ConsentRequired, RecordingRequired: *req.RecordingRequired}
	if _, err := h.db.Pool.Exec(c.Request.Context(), `
		INSERT INTO remote_support_policies (org_id, consent_required, recording_required, updated_by)
		VALUES ($1::uuid, $2, $3, NULLIF($4, '')::uuid)
		ON CONFLICT (org_id) DO UPDATE
		   SET consent_required = EXCLUDED.consent_required, recording_required = EXCLUDED.recording_required,
		       updated_at = NOW(), updated_by = EXCLUDED.updated_by`,
		org, p.ConsentRequired, p.RecordingRequired, getUserID(c)); err != nil {
		h.logger.Error("could not save the remote support policy", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save the remote support policy"})
		return
	}
	h.audit(c.Request.Context(), "remote_support.policy_set", org, "success",
		"user="+getUserID(c)+" consent_required="+yesNo(p.ConsentRequired)+" recording_required="+yesNo(p.RecordingRequired))
	h.writePolicy(c, p)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// deviceMayJoin holds the device to the consent rule at the broker, so a
// session nobody allowed carries nothing whatever the agent does. Android's
// agent answers no prompt of ours: the system asks the person before it hands
// over the screen, and the agent connects only after that, so its arrival is
// the consent.
func (h *RemoteSupportHandler) deviceMayJoin(ctx context.Context, sessionID, agentID string) (bool, error) {
	ctx = orgctx.WithBypassRLS(ctx)
	var allowed, android bool
	//orgscope:ignore the device joins its own session — device auth, no tenant on the request
	err := h.db.Pool.QueryRow(ctx, `
		SELECT NOT COALESCE(s.consent_required, false) OR COALESCE(s.consent_status, '') = 'granted',
		       COALESCE(a.platform, '') = 'android' AND COALESCE(s.consent_status, '') = 'pending'
		  FROM remote_support_sessions s
		  LEFT JOIN enrolled_agents a ON a.agent_id = s.agent_id AND a.org_id = s.org_id
		 WHERE s.id = $1 AND s.agent_id = $2 AND s.status IN ('pending', 'active')`,
		sessionID, agentID).Scan(&allowed, &android)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || allowed || !android {
		return allowed, err
	}
	//orgscope:ignore the device joins its own session — device auth, no tenant on the request
	if _, err := h.db.Pool.Exec(ctx, `
		UPDATE remote_support_sessions SET consent_status = 'granted', consent_decided_at = NOW()
		 WHERE id = $1 AND consent_status = 'pending'`, sessionID); err != nil {
		return false, err
	}
	h.audit(ctx, "remote_support.consent_granted", sessionID, "success", "agent="+agentID+" asked_by=android")
	return true, nil
}
