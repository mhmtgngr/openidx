// Package access provides agent enrollment, reporting, and configuration API endpoints.
package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access/posturevocab"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/pushenroll"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// AgentAPIHandler handles HTTP endpoints for agent communication.
type AgentAPIHandler struct {
	logger        *zap.Logger
	db            *database.PostgresDB
	zm            *ZitiManager
	conf          *config.Config
	playIntegrity *PlayIntegrityVerifier
	redis         *redis.Client
	// revokeDevice, when set, is the full cross-pillar device revoke the
	// user-devices page runs (Service.executeDeviceRevoke), so a revoke from
	// Agent Fleet cuts as much as one from the user's page.
	revokeDevice func(ctx context.Context, orgID, agentID, zitiIdentityID, knownDeviceID string) *DeviceRevokeResult
	// reinstateGate and zitiNow: see SetReinstateControls.
	reinstateGate gin.HandlerFunc
	zitiNow       func() *ZitiManager
}

// SetReinstateControls sets what lifting a revoke needs from the service: the
// second-factor gate the route carries, whatever STEPUP_GATE says, and the
// controller as it is connected now.
func (h *AgentAPIHandler) SetReinstateControls(gate gin.HandlerFunc, ziti func() *ZitiManager) {
	h.reinstateGate, h.zitiNow = gate, ziti
}

// SetDeviceRevoker wires the full device revoke into HandleRevokeAgent.
func (h *AgentAPIHandler) SetDeviceRevoker(f func(ctx context.Context, orgID, agentID, zitiIdentityID, knownDeviceID string) *DeviceRevokeResult) {
	h.revokeDevice = f
}

// NewAgentAPIHandler constructs an AgentAPIHandler. conf is the access-service
// config (may be nil in tests); it is the authoritative source for handler
// config (auto-trust, downloads dir, session TTL) since the Ziti manager is
// wired at runtime and may be nil at construction time.
func NewAgentAPIHandler(logger *zap.Logger, db *database.PostgresDB, zm *ZitiManager, conf *config.Config) *AgentAPIHandler {
	return &AgentAPIHandler{
		logger: logger,
		db:     db,
		zm:     zm,
		conf:   conf,
	}
}

// cfg returns the access-service config. Prefers the directly-injected config
// (always present) over the Ziti manager's copy, because the manager is wired
// asynchronously at runtime and svc.ziti() is typically nil when the handler is
// constructed — which previously made all config-gated features (auto-trust)
// silently read their zero value.
func (h *AgentAPIHandler) cfg() *config.Config {
	if h.conf != nil {
		return h.conf
	}
	if h.zm != nil {
		return h.zm.cfg
	}
	return nil
}

// SetPlayIntegrityVerifier installs the Play Integrity verifier used by
// HandleReport. Optional — when nil (or unconfigured) HandleReport stores
// agent-supplied tokens unchanged and emits a warning audit so admins know
// they're trusting unverified attestations.
func (h *AgentAPIHandler) SetPlayIntegrityVerifier(v *PlayIntegrityVerifier) {
	h.playIntegrity = v
}

// SetRedis installs the Redis client used to mint push-enrollment tickets at
// agent-enrollment time (FastPass convergence). Optional — when nil, enrollment
// still succeeds; the response simply omits the push-enroll ticket and the
// device registers as a push approver via the normal (separate) QR flow.
func (h *AgentAPIHandler) SetRedis(c *redis.Client) {
	h.redis = c
}

// logAuditEvent emits a structured audit log entry for an agent lifecycle event.
// The log line uses the "AUDIT" message with consistent fields so that log
// aggregation pipelines (e.g. Loki, Elasticsearch) can index and query them.
func (h *AgentAPIHandler) logAuditEvent(action, agentID, outcome, detail string) {
	h.logger.Info("AUDIT",
		zap.String("service", "access-service"),
		zap.String("category", "agent_lifecycle"),
		zap.String("action", action),
		zap.String("agent_id", agentID),
		zap.String("outcome", outcome),
		zap.String("detail", detail),
		zap.Time("timestamp", time.Now().UTC()),
	)
}

// logAuditEventToDB persists an audit record to unified_audit_events when the DB
// is available. Errors are logged as warnings so they never block the caller.
func (h *AgentAPIHandler) logAuditEventToDB(ctx context.Context, action, agentID, outcome, detail string) {
	if h.db == nil || h.db.Pool == nil {
		return
	}
	details := map[string]interface{}{
		"agent_id": agentID,
		"outcome":  outcome,
		"detail":   detail,
	}
	detailsJSON, _ := json.Marshal(details)
	// user_id must be NULL for agent-lifecycle events: an agent_id is not a
	// users.id. The agent_id is in details.agent_id above.
	//
	// The org comes from the request. An agent enrolling before it belongs to
	// anyone has none, and falls back to the primary org rather than losing the
	// record — the same trade the rest of the unified stream makes.
	orgID, _ := orgctx.AuditOrgID(ctx)
	_, err := h.db.Pool.Exec(ctx, `
		INSERT INTO unified_audit_events (id, org_id, source, event_type, user_id, details, created_at)
		VALUES ($1, $2, 'access-service', $3, NULL, $4, NOW())
	`, uuid.New().String(), orgID, action, detailsJSON)
	if err != nil {
		h.logger.Warn("logAuditEventToDB: failed to persist audit event",
			zap.String("action", action),
			zap.String("agent_id", agentID),
			zap.Error(err))
	}
}

// RegisterAgentPublicRoutes registers endpoints that agents reach BEFORE they
// have a tenant JWT: enrollment (carries an enrollment token), posture report
// (carries X-Agent-ID + auth token), and config (same). These MUST NOT be
// mounted behind the JWKS Auth middleware, since agents authenticate via their
// own credentials.
func (h *AgentAPIHandler) RegisterAgentPublicRoutes(r *gin.RouterGroup) {
	r.POST("/agent/enroll", h.HandleEnroll)
	r.POST("/agent/report", h.HandleReport)
	r.GET("/agent/config", h.HandleConfig)
	// An agent that enrolled before it had a device key offers it here.
	r.POST("/agent/device-key", h.HandleRegisterDeviceKey)
	r.POST("/agent/commands/:command_id/result", h.HandleAgentCommandResult)
	// What the device's own doctor found (agent_diagnostics.go).
	r.POST("/agent/diagnostics", h.HandleAgentDiagnostics)
	// TPM attestation of the device key, recorded and not enforced (agent_tpm.go).
	r.POST("/agent/tpm/challenge", h.HandleTPMChallenge)
	r.POST("/agent/tpm/proof", h.HandleTPMProof)
}

// RegisterAgentAdminRoutes registers endpoints that REQUIRE a valid OpenIDX
// OAuth JWT: enrollment-token CRUD, agent listing / approve / revoke, the
// OAuth-based agent enrollment used by mobile clients, and Android QR /
// APK-info admin helpers. Mount behind middleware.Auth.
//
// operator is the role gate on the fleet: the console gives Agent Fleet to
// operators. An enrollment token or QR code admits a device into the
// organization, approving a device puts it on the network (the response
// carries its Ziti enrollment JWT), revoking one takes a user's device off it,
// and the list and posture reads describe every user's devices. A user's own
// enrollment -- the OAuth path and the enrollment session -- stays open, and
// the APK info is public.
//
// stepUp is the MFA-freshness gate on minting an enrollment token: a fleet
// token admits up to max_uses machines for up to a year, so minting one is a
// credential issue like a PAM reveal. Revoking one is not gated (ending
// access is never the thing to interrupt for a second factor).
//
// admin is the role gate on the organization's agent settings (claim_mode);
// requireAdminRole carries the fresh-MFA gate for its writes.
func (h *AgentAPIHandler) RegisterAgentAdminRoutes(r *gin.RouterGroup, stepUp, admin, operator gin.HandlerFunc) {
	r.POST("/agent/enroll/oauth", h.HandleEnrollOAuth)
	// The tray's "Sign in" claims an ownerless device for the signed-in person:
	// the device's own credential in X-Agent-ID + X-Auth-Token, the person's in
	// Authorization (agent_claim.go).
	r.POST("/agent/claim", h.HandleClaimAgent)
	r.GET("/agent/settings", withGate(admin, h.HandleGetAgentSettings)...)
	r.PUT("/agent/settings", withGate(admin, h.HandleUpdateAgentSettings)...)
	// The rollout operator: how the update is going and the step the rules
	// recommend. Reading is the operator's; approving a step changes the ring,
	// which is the admin's (the same gate as PUT /agent/settings).
	r.GET("/agent/rollout", withGate(operator, h.HandleGetRollout)...)
	r.POST("/agent/rollout/proposals/:id/approve", withGate(admin, h.HandleApproveRolloutProposal)...)
	r.POST("/agent/rollout/proposals/:id/reject", withGate(admin, h.HandleRejectRolloutProposal)...)
	r.POST("/agent/enroll/session", h.HandleCreateEnrollSession)
	r.GET("/agent/enroll/session/:id/status", h.HandleEnrollSessionStatus)
	r.DELETE("/agent/enroll/session/:id", h.HandleCancelEnrollSession)
	r.POST("/agent/tokens", withGate(operator, withGate(stepUp, h.HandleGenerateToken)...)...)
	r.GET("/agent/tokens", withGate(operator, h.HandleListTokens)...)
	r.DELETE("/agent/tokens/:token_id", withGate(operator, h.HandleRevokeToken)...)
	r.GET("/agents", withGate(operator, h.HandleListAgents)...)
	r.GET("/agents/:agent_id/posture", withGate(operator, h.HandleAgentPosture)...)
	// DELETE revokes; with ?purge=1 it deletes a retired device's row, which
	// is irreversible and so takes fresh MFA (agent_lifecycle.go).
	r.DELETE("/agents/:agent_id", withGate(operator, withGate(gateWhenPurging(stepUp), h.HandleRevokeAgent)...)...)
	// Identity continuity (v252): reassign the owner, lift a revoke so the
	// device may enrol again, retire it for good. Each is a fleet change an
	// operator makes with fresh MFA.
	r.PUT("/agents/:agent_id/tags", withGate(operator, h.HandleSetAgentTags)...)
	r.PUT("/agents/:agent_id/owner", withGate(operator, withGate(stepUp, h.HandleReassignAgentOwner)...)...)
	reinstateGate := stepUp
	if h.reinstateGate != nil {
		reinstateGate = h.reinstateGate
	}
	r.POST("/agents/:agent_id/reinstate", withGate(operator, withGate(reinstateGate, h.HandleReinstateAgent)...)...)
	r.POST("/agents/:agent_id/retire", withGate(operator, withGate(stepUp, h.HandleRetireAgent)...)...)
	r.POST("/agents/:agent_id/approve", withGate(operator, h.HandleApproveAgent)...)
	// Fleet commands (agent_commands.go); reenroll and uninstall need fresh MFA.
	r.POST("/agents/:agent_id/commands", withGate(operator, withGate(gateCommandKind(stepUp), h.HandleQueueAgentCommand)...)...)
	r.GET("/agents/:agent_id/commands", withGate(operator, h.HandleListAgentCommands)...)
	r.GET("/agents/:agent_id/commands/:command_id/artifact", withGate(operator, h.HandleAgentCommandArtifact)...)
	r.DELETE("/agents/:agent_id/commands/:command_id", withGate(operator, h.HandleCancelAgentCommand)...)
	r.POST("/agent/qr", withGate(operator, h.HandleGenerateQR)...)
	r.GET("/agent/apk-info", h.HandleAPKInfo)
}

// recordEnrollmentTokenOnAgent stamps the token a device enrolled with, and
// the fleet token's default tags, on its row (v250). Tags are merged, not
// replaced, so a re-enrolment does not take off tags an administrator added.
// Bookkeeping: a failure is logged, the enrolment stands.
func (h *AgentAPIHandler) recordEnrollmentTokenOnAgent(ctx context.Context, agentID, orgID string, req enrollRequest) {
	if req.enrolledWithTokenID == "" || h.db == nil || h.db.Pool == nil {
		return
	}
	tags := req.tokenTags
	if tags == nil {
		tags = []string{}
	}
	if _, err := h.db.Pool.Exec(ctx, `
		UPDATE enrolled_agents
		   SET enrolled_with_token_id = $3::uuid,
		       tags = ARRAY(SELECT DISTINCT t FROM unnest(COALESCE(tags, '{}') || $4::text[]) AS t ORDER BY t)
		 WHERE agent_id = $1 AND org_id = $2
	`, agentID, orgID, req.enrolledWithTokenID, tags); err != nil {
		h.logger.Warn("could not record the enrollment token and its tags on the agent", zap.Error(err))
	}
}

// enrollRequest is the optional JSON body accepted by HandleEnroll.
type enrollRequest struct {
	Token string `json:"token"`
	// Code is the enrollment-session code (unified onboarding). When the agent
	// enrolls from a deep-link / short code it may carry the code here instead of
	// the Authorization header; HandleEnroll treats it as the bearer token.
	Code           string `json:"code"`
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Platform       string `json:"platform"`
	FormFactor     string `json:"form_factor"`
	ManagementMode string `json:"management_mode"` // device_owner | profile_owner | unmanaged
	// DeviceFingerprint is a stable per-machine identifier (e.g. Windows
	// MachineGuid, else a hostname-derived fallback). When present, enrollment
	// reuses the existing agent_id/auth_token for that device instead of minting
	// a new row on every install — so one physical machine maps to one agent.
	DeviceFingerprint string `json:"device_fingerprint"`
	// DeviceFingerprintPrev is the fingerprint an older agent sent for the
	// same machine (the hostname-folded one, v252). An agent sends it for a few
	// releases so the row enrolled under it moves to the stable fingerprint
	// instead of a second row appearing.
	DeviceFingerprintPrev string `json:"device_fingerprint_prev"`
	// DeviceKey is the public half of the key the agent keeps where it cannot
	// be exported (agent_device_key.go). Recorded at enrolment; an enrolment
	// without one clears any key left from before.
	DeviceKey *deviceKeyRequest `json:"device_key,omitempty"`

	// Server-side only, never read from the body: the enrollment token the
	// device presented and the tags it stamps (v250).
	enrolledWithTokenID string
	tokenTags           []string
	// provenKey is DeviceKey once the request's own signature showed that the
	// caller holds its private half (readEnrollRequest).
	provenKey *ecdsa.PublicKey
}

// enrollResponse is returned by HandleEnroll on success.
type enrollResponse struct {
	AgentID   string `json:"agent_id"`
	DeviceID  string `json:"device_id"`
	AuthToken string `json:"auth_token"`
}

// normalizePlatform maps caller-supplied platform strings to the canonical set
// stored in enrolled_agents.platform. Anything unrecognized becomes "unknown"
// so the column stays well-formed and downstream platform-filtered queries
// remain predictable.
func normalizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "linux":
		return "linux"
	case "darwin", "macos":
		return "macos"
	case "windows":
		return "windows"
	case "android":
		return "android"
	case "ios":
		return "ios"
	default:
		return "unknown"
	}
}

// normalizeFormFactor returns the canonical form_factor or "" if unknown so
// callers can leave it unset rather than persist garbage.
func normalizeFormFactor(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "desktop", "laptop", "phone", "tablet", "kiosk", "server":
		return strings.ToLower(strings.TrimSpace(f))
	default:
		return ""
	}
}

// normalizeManagementMode maps the Android management posture to the
// canonical enum stored in enrolled_agents.management_mode. Unknown /
// empty input becomes "" so the column stays NULL rather than holding
// a garbage value (a legacy Go-agent enroll doesn't send this field).
func normalizeManagementMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "device_owner", "profile_owner", "unmanaged":
		return strings.ToLower(strings.TrimSpace(m))
	default:
		return ""
	}
}

// issuedAgentCredentials carries everything the caller (HandleEnroll /
// HandleEnrollOAuth) needs to assemble a response after the agent record is
// persisted.
type issuedAgentCredentials struct {
	AgentID     string
	DeviceID    string
	AuthToken   string
	Status      string
	ZitiJWT     string
	ZitiService string
}

// revokedAgentError is issueAgentCredentials' refusal to re-enrol a device
// whose fingerprint names an agent that an administrator revoked. agentID is
// that agent, for the audit record; it is never sent to the caller.
type revokedAgentError struct {
	agentID string
	// quarantined: the device is suspended by an administrator, not revoked.
	quarantined bool
}

func (e revokedAgentError) Error() string {
	return "agent " + e.agentID + " has been revoked; enrolment does not reinstate it"
}

// ownedAgentError is issueAgentCredentials' refusal to re-enrol, from one
// person's session, a device that another person owns. The fingerprint is
// the client's own claim, so accepting it would let any signed-in user of the
// organization take a colleague's machine over: its credential, its posture,
// its device trust. A fleet-token enrolment names no person and may still
// re-enrol it (the owner stays); moving a device to someone else is an
// administrator's change.
type ownedAgentError struct {
	agentID string
	// unproven: nobody owns the device, and the request did not show it comes
	// from the device.
	unproven bool
	// keyLost: the device was reinstated after a revoke and the request is not
	// signed with the key it had.
	keyLost bool
}

func (e ownedAgentError) Error() string {
	return "agent " + e.agentID + " belongs to another user; enrolment does not move it"
}

// issueAgentCredentials performs the credential-minting half of enrollment
// shared by every enrollment path:
//
//  1. Generate agent_id / device_id / auth_token.
//  2. Persist the enrolled_agents row with platform, form_factor, method, etc.
//  3. Optionally provision a Ziti identity (returning its JWT).
//
// It does NOT validate enrollment tokens or OAuth JWTs; that lives in the
// HTTP handlers, which decide whether to call this helper at all.
//
// orgID is the tenant the device enrols into (v197): the tenant of the token
// or session that admitted it, or of the OAuth caller. Every row this writes
// carries it, and the stable-identity lookup is within it -- one physical
// machine may be managed by two tenants, and each sees its own agent.
//
// The only error it returns is revokedAgentError, when the fingerprint names a
// revoked agent in orgID. Nothing is written in that case and no credential is
// minted; the caller answers it with refuseRevokedReenrolment.
func (h *AgentAPIHandler) issueAgentCredentials(
	ctx context.Context,
	req enrollRequest,
	method string,
	enrolledByUserID string,
	orgID string,
) (issuedAgentCredentials, error) {
	agentID := "agent-" + uuid.New().String()[:8]
	deviceID := "device-" + uuid.New().String()[:8]
	authToken := rand.Text()
	authTokenHash := sha256Hex(authToken)
	status := "active"

	platform := normalizePlatform(req.Platform)
	if platform == "unknown" && req.OS != "" {
		platform = normalizePlatform(req.OS)
	}
	formFactor := normalizeFormFactor(req.FormFactor)
	managementMode := normalizeManagementMode(req.ManagementMode)
	isDeviceOwner := managementMode == "device_owner"

	metadata, _ := json.Marshal(map[string]string{
		"hostname":        req.Hostname,
		"os":              req.OS,
		"arch":            req.Arch,
		"platform":        platform,
		"form_factor":     formFactor,
		"management_mode": managementMode,
	})

	if h.db != nil && h.db.Pool != nil {
		// Stable-identity path: if this device has enrolled before (same
		// device_fingerprint), reuse its agent_id/device_id and just rotate the
		// auth token + refresh metadata, instead of creating a duplicate row.
		// This makes re-installs / upgrades idempotent — one physical machine
		// stays one agent. Falls through to a fresh INSERT when the device is
		// new or sends no fingerprint (legacy clients).
		//
		// A revoked row is the exception. The fingerprint is the client's own
		// claim, so re-enrolment by fingerprint used to let anyone holding a
		// valid enrollment token -- or any user of the organization, through
		// /agent/enroll/oauth -- name a machine an administrator had revoked
		// and be handed a fresh, active credential for it. An administrator's
		// revoke now stands: the row is left as it is and no credential is
		// minted. Suspended and pending rows still re-enrol to active. A
		// suspension is the grace-period sweep's, not an administrator's, and
		// re-enrolment is the only thing that lifts it; nothing writes pending
		// any more, and a re-enrolled pending row gets no more than a fresh
		// enrolment with the same token would.
		if fp := strings.TrimSpace(req.DeviceFingerprint); fp != "" {
			var existingAgentID, existingDeviceID, existingStatus, existingOwner, existingKey string
			var quarantined, keyHeld bool
			// The row is found by the stable fingerprint or by the one an older
			// agent sent for this machine (v252), the stable one first. A retired
			// row is out of the fleet: its machine enrolling again is a new row.
			prev := strings.TrimSpace(req.DeviceFingerprintPrev)
			if prev == "" {
				prev = fp
			}
			err := h.db.Pool.QueryRow(ctx, `
                SELECT agent_id, device_id, status, COALESCE(enrolled_by_user_id::text, ''),
                       COALESCE(device_public_key, ''), quarantined_at IS NOT NULL,
                       device_public_key IS NOT NULL AND device_key_bound_at IS NULL
                  FROM enrolled_agents
                WHERE device_fingerprint IN ($1, $3) AND org_id = $2 AND status <> 'retired'
                ORDER BY (device_fingerprint = $1) DESC, last_seen_at DESC NULLS LAST
                LIMIT 1
            `, fp, orgID, prev).Scan(&existingAgentID, &existingDeviceID, &existingStatus, &existingOwner, &existingKey, &quarantined, &keyHeld)
			if err == nil && existingStatus == agentStatusRevoked {
				return issuedAgentCredentials{}, revokedAgentError{agentID: existingAgentID}
			}
			if err == nil && quarantined {
				return issuedAgentCredentials{}, revokedAgentError{agentID: existingAgentID, quarantined: true}
			}
			// A device reinstated after a revoke had a key: only its holder
			// may take the row back (reinstateRevoked).
			if err == nil && keyHeld && !req.provesKey(existingKey) {
				return issuedAgentCredentials{}, ownedAgentError{agentID: existingAgentID, keyLost: true}
			}
			if err == nil && enrolledByUserID != "" && existingOwner != "" &&
				!strings.EqualFold(existingOwner, enrolledByUserID) {
				return issuedAgentCredentials{}, ownedAgentError{agentID: existingAgentID}
			}
			// The fingerprint is a claim any local account of the machine can
			// compute. A person naming a device nobody owns has to show the
			// device itself is asking, by signing with the key on its row.
			if err == nil && enrolledByUserID != "" && existingOwner == "" && !req.provesKey(existingKey) {
				return issuedAgentCredentials{}, ownedAgentError{agentID: existingAgentID, unproven: true}
			}
			if err == nil && existingAgentID != "" {
				// A person enrolling the device again from their own session
				// (an enrolment code, or the OAuth path) claims a device nobody
				// owns: one enrolled with a fleet token, which names no one. A
				// device the same person owns stays theirs; one another person
				// owns was refused above (ownedAgentError).
				var claimArg interface{}
				if enrolledByUserID != "" {
					claimArg = enrolledByUserID
				}
				// The status and owner tests are repeated in the UPDATE so that a
				// revoke or a claim landing between the read above and this write
				// is not undone.
				tag, upErr := h.db.Pool.Exec(ctx, `
                    UPDATE enrolled_agents
                       SET auth_token_hash = $2, status = 'active', metadata = $3,
                           platform = COALESCE(NULLIF($4,''), platform),
                           form_factor = COALESCE(NULLIF($5,''), form_factor),
                           enrollment_method = COALESCE(NULLIF($6,''), enrollment_method),
                           management_mode = COALESCE(NULLIF($7,''), management_mode),
                           is_device_owner = $8, last_seen_at = NOW(),
                           enrolled_by_user_id = COALESCE(enrolled_by_user_id, $11::uuid),
                           device_fingerprint = $12,
                           hostname = COALESCE(NULLIF($13,''), hostname)
                     WHERE agent_id = $1 AND org_id = $9 AND status NOT IN ($10, 'retired') AND quarantined_at IS NULL
                       AND ($11::uuid IS NULL OR enrolled_by_user_id IS NULL OR enrolled_by_user_id = $11::uuid)
                `, existingAgentID, authTokenHash, metadata,
					platform, formFactor, method, managementMode, isDeviceOwner, orgID, agentStatusRevoked, claimArg,
					fp, strings.TrimSpace(req.Hostname))
				switch {
				case upErr != nil:
					h.logger.Error("Failed to refresh existing agent enrollment", zap.Error(upErr))
				case tag.RowsAffected() == 0:
					// The row was there a moment ago and nothing deletes agent
					// rows, so a predicate stopped matching: it was revoked, or
					// another person claimed it, in between. Neither is minted.
					if enrolledByUserID != "" && h.agentOwnedByAnother(ctx, existingAgentID, orgID, enrolledByUserID) {
						return issuedAgentCredentials{}, ownedAgentError{agentID: existingAgentID}
					}
					return issuedAgentCredentials{}, revokedAgentError{agentID: existingAgentID}
				default:
					h.logger.Info("Re-enrolled existing device (stable identity)",
						zap.String("agent_id", existingAgentID), logsafe.String("fingerprint", fp))
					reused := issuedAgentCredentials{
						AgentID:   existingAgentID,
						DeviceID:  existingDeviceID,
						AuthToken: authToken,
						Status:    "active",
					}
					// Provision a Ziti identity on re-enroll too, if the device
					// doesn't have one yet (e.g. it first enrolled before overlay
					// was enabled). Without this, a returning device would never
					// get an overlay identity and remote-support-over-Ziti would
					// stay off for it.
					h.ensureAgentZitiIdentity(ctx, existingAgentID, &reused)
					h.recordEnrollmentTokenOnAgent(ctx, existingAgentID, orgID, req)
					return reused, nil
				}
			}
		}

		// Use NULLIF so empty string columns don't leak past the platform check;
		// platform stays NULL for legacy callers that omit it.
		var userIDArg interface{}
		if enrolledByUserID != "" {
			userIDArg = enrolledByUserID
		}
		var fpArg interface{}
		if fp := strings.TrimSpace(req.DeviceFingerprint); fp != "" {
			fpArg = fp
		}
		_, err := h.db.Pool.Exec(ctx, `
            INSERT INTO enrolled_agents (
                agent_id, device_id, status, auth_token_hash,
                enrolled_at, compliance_status, metadata,
                platform, form_factor, enrollment_method, enrolled_by_user_id,
                management_mode, is_device_owner, device_fingerprint, org_id, hostname
            )
            VALUES ($1,$2,$3,$4, NOW(), 'unknown', $5,
                    NULLIF($6,''), NULLIF($7,''), NULLIF($8,''), $9,
                    NULLIF($10,''), $11, $12, $13, NULLIF($14,''))
        `, agentID, deviceID, status, authTokenHash, metadata,
			platform, formFactor, method, userIDArg,
			managementMode, isDeviceOwner, fpArg, orgID, strings.TrimSpace(req.Hostname))
		if err != nil {
			h.logger.Error("Failed to persist agent enrollment", zap.Error(err))
		} else {
			h.recordEnrollmentTokenOnAgent(ctx, agentID, orgID, req)
		}
	}

	result := issuedAgentCredentials{
		AgentID:   agentID,
		DeviceID:  deviceID,
		AuthToken: authToken,
		Status:    status,
	}

	h.ensureAgentZitiIdentity(ctx, agentID, &result)
	return result, nil
}

// refuseOwnedReenrolment answers an enrolment, made from one person's session,
// whose device fingerprint names a device another person owns. No credential
// was minted; a single-use token stays spent. The audit names the device and
// the person who tried, because a session re-enrolling a colleague's machine
// is what someone taking it over looks like.
func (h *AgentAPIHandler) refuseOwnedReenrolment(c *gin.Context, orgID string, owned ownedAgentError, detail string) {
	agentID := owned.agentID
	ctx := c.Request.Context()
	if orgID != "" {
		ctx = orgctx.With(ctx, orgctx.Org{ID: orgID})
	}
	if owned.keyLost {
		detail = "reinstated device did not prove its key; re-enrolment refused " + detail
		h.logAuditEvent("agent.enroll_denied", agentID, "denied", detail)
		h.logAuditEventToDB(ctx, "agent.enroll_denied", agentID, "denied", detail)
		c.JSON(http.StatusConflict, gin.H{
			"error": "device key required",
			"code":  codeReinstateKeyRequired,
			"error_description": "this device was reinstated and has to enrol with the key it had; if it no longer " +
				"has it, an administrator must retire it, and it then enrols as a new device",
		})
		return
	}
	if owned.unproven {
		detail = "fingerprint_not_owned: the device did not prove itself; re-enrolment refused " + detail
		h.logAuditEvent("agent.enroll_denied", agentID, "denied", detail)
		h.logAuditEventToDB(ctx, "agent.enroll_denied", agentID, "denied", detail)
		c.JSON(http.StatusConflict, gin.H{
			"error": "device is already enrolled",
			"code":  "agent_ownership_unproven",
			"error_description": "this device is already enrolled for the organization and names no person; " +
				"sign in from the agent's tray to make it yours, or ask an administrator to assign it to you",
		})
		return
	}
	detail = "device belongs to another user; re-enrolment refused " + detail
	h.logAuditEvent("agent.enroll_denied", agentID, "denied", detail)
	h.logAuditEventToDB(ctx, "agent.enroll_denied", agentID, "denied", detail)
	c.JSON(http.StatusConflict, gin.H{
		"error": "device belongs to another user",
		"code":  "agent_owned_by_another_user",
		"error_description": "this device is enrolled to another person in this organization; " +
			"an administrator can move it to you",
	})
}

// agentOwnedByAnother reports whether agentID now has an owner other than
// userID, to tell a lost claim race from a revoke after a conditional update
// matched nothing.
func (h *AgentAPIHandler) agentOwnedByAnother(ctx context.Context, agentID, orgID, userID string) bool {
	var owner string
	if err := h.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(enrolled_by_user_id::text, '') FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgID).Scan(&owner); err != nil {
		return false
	}
	return owner != "" && !strings.EqualFold(owner, userID)
}

// refuseRevokedReenrolment answers an enrolment whose device fingerprint names
// an agent an administrator revoked, and audits the refusal in the agent's
// tenant (which is the tenant the enrolment was admitted into: the fingerprint
// lookup is within it).
//
// The answer is the one every agent route gives a revoked agent, 403 with code
// agent_revoked (see refuseRevokedAgent), so a client tells the two apart from
// "the server is unreachable" the same way. An administrator lifts the revoke
// with POST /agents/:id/reinstate (agent_lifecycle.go); enrolment alone never
// does.
//
// detail names the enrolment path and who or what admitted it, so the audit
// trail shows who tried to bring the device back.
func (h *AgentAPIHandler) refuseRevokedReenrolment(c *gin.Context, orgID string, refused revokedAgentError, detail string) {
	agentID := refused.agentID
	ctx := c.Request.Context()
	if orgID != "" {
		ctx = orgctx.With(ctx, orgctx.Org{ID: orgID})
	}
	if refused.quarantined {
		detail = "agent quarantined; re-enrolment refused " + detail
		h.logAuditEvent("agent.enroll_denied", agentID, "denied", detail)
		h.logAuditEventToDB(ctx, "agent.enroll_denied", agentID, "denied", detail)
		c.JSON(http.StatusForbidden, gin.H{
			"error": "device quarantined",
			"code":  "agent_quarantined",
			"error_description": "an administrator quarantined this device; enrolling it again does not lift that, " +
				"an administrator must reinstate it",
		})
		return
	}
	detail = "agent revoked; re-enrolment refused " + detail
	h.logAuditEvent("agent.enroll_denied", agentID, "denied", detail)
	h.logAuditEventToDB(ctx, "agent.enroll_denied", agentID, "denied", detail)
	c.JSON(http.StatusForbidden, gin.H{
		"error": "agent revoked",
		"code":  "agent_revoked",
		"error_description": "an administrator revoked this device in this organization, " +
			"and enrolling it again does not reinstate it; an administrator must Reinstate it first",
	})
}

// ensureAgentZitiIdentity provisions a Ziti (OpenZiti) identity for the agent
// tagged "openidx-agent" and stamps it on the enrolled_agents row, returning the
// enrollment JWT on the result. No-op when overlay is disabled, the Ziti manager
// is absent, the credential isn't active, or the agent already has an identity.
// Called on both fresh enroll and fingerprint re-enroll so a returning device
// (that first enrolled before overlay was on) still gets an identity.
func (h *AgentAPIHandler) ensureAgentZitiIdentity(ctx context.Context, agentID string, result *issuedAgentCredentials) {
	if result.Status != "active" || h.zm == nil {
		return
	}
	if !agentZitiOverlayEnabled() {
		h.logger.Debug("Ziti overlay for agents disabled; enrolling over HTTPS only "+
			"(set ZITI_AGENT_OVERLAY_ENABLED=true when the controller is reachable from agents)",
			zap.String("agent_id", agentID))
		return
	}
	// If the agent already has a Ziti identity, decide based on whether it has
	// actually completed enrollment. A common case: the identity was created on a
	// prior enroll but the device never consumed the one-time-token (e.g. it
	// couldn't reach the controller), so the OTT is still pending. In that case we
	// must re-hand the device the pending JWT, otherwise it can never enroll. If
	// the identity is already enrolled (no pending OTT), leave it alone.
	if h.db != nil && h.db.Pool != nil {
		var existing string
		if err := h.db.Pool.QueryRow(ctx,
			`SELECT COALESCE(ziti_identity_id,'') FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
			agentID, orgIDFrom(ctx)).Scan(&existing); err == nil && existing != "" {
			// The agent has an identity, so it can route the base API over the
			// overlay: always advertise the service, even when already enrolled.
			result.ZitiService = remoteSupportZitiService
			if jwt, jerr := h.zm.GetIdentityEnrollmentJWT(ctx, existing); jerr == nil && jwt != "" {
				result.ZitiJWT = jwt
				h.logger.Info("Re-issued pending Ziti enrollment JWT for agent",
					zap.String("agent_id", agentID), zap.String("ziti_id", existing))
			}
			return
		}
	}
	// dev-<agent_id>, with the device's own attributes (device_identity.go).
	attrs, aerr := h.zm.DeviceAttributes(ctx, agentID)
	if aerr != nil {
		attrs = deviceAttributesFrom(agentID, "", nil, false)
	}
	name := deviceIdentityName(agentID)
	zitiID, zitiJWT, err := h.zm.CreateIdentity(ctx, name, "Device", attrs)
	if err != nil {
		// The DB row lost its ziti_identity_id but an identity with this name
		// still exists in the controller (orphan). Delete it and recreate so the
		// device gets a fresh, un-enrolled JWT it can enroll with.
		if strings.Contains(err.Error(), "duplicate value") {
			orphanID := h.findZitiIdentityByName(ctx, name)
			if orphanID == "" {
				orphanID = h.findZitiIdentityByName(ctx, agentID) // the pre-release name
			}
			if orphanID != "" {
				if delErr := h.zm.DeleteIdentity(ctx, orphanID); delErr == nil {
					zitiID, zitiJWT, err = h.zm.CreateIdentity(ctx, name, "Device", attrs)
				} else {
					h.logger.Warn("Failed to delete orphan Ziti identity",
						zap.String("agent_id", agentID), zap.Error(delErr))
				}
			}
		}
		if err != nil {
			h.logger.Warn("Failed to create Ziti identity for agent",
				zap.String("agent_id", agentID), zap.Error(err))
			return
		}
	}
	// The identity now exists on the controller carrying #openidx-agent, and
	// this is the only thing that ties it to an agent row. Losing it leaves an
	// overlay identity with that attribute which no agent record names -- so
	// removing the agent does not remove its network access, and the console
	// cannot show it.
	//
	// It is recoverable rather than permanent: the duplicate-value branch
	// above finds the orphan by name on the next enrolment and replaces it.
	// That recovery only runs when somebody enrols again, though, so the gap
	// has to be visible in the meantime.
	if h.db != nil && h.db.Pool != nil {
		if _, err := h.db.Pool.Exec(ctx,
			"UPDATE enrolled_agents SET ziti_identity_id = $1 WHERE agent_id = $2 AND org_id = $3",
			zitiID, agentID, orgIDFrom(ctx)); err != nil {
			h.logger.Error("created a Ziti identity for an agent and could not link it to the agent row; "+
				"the identity holds #openidx-agent on the overlay and nothing in the product names it "+
				"until this agent enrols again",
				logsafe.String("agent_id", agentID), zap.String("ziti_id", zitiID), zap.Error(err))
		}
	}
	result.ZitiJWT = zitiJWT
	result.ZitiService = remoteSupportZitiService
	if serr := h.zm.SyncDeviceIdentity(ctx, agentID); serr != nil {
		h.logger.Warn("device identity: created on the controller but not recorded in ziti_identities; the poller retries",
			logsafe.String("agent_id", agentID), zap.Error(serr))
	}
	h.logger.Info("Ziti identity created for agent",
		zap.String("agent_id", agentID), zap.String("ziti_id", zitiID))
}

// findZitiIdentityByName returns the controller-side identity ID whose name
// matches agentID, or "" if none. Used to reclaim an orphaned identity when the
// DB lost the mapping but the controller still holds it. Queries the controller
// with a name filter so it doesn't depend on identity-list paging.
func (h *AgentAPIHandler) findZitiIdentityByName(ctx context.Context, agentID string) string {
	if h.zm == nil {
		return ""
	}
	return h.zm.FindIdentityIDByName(ctx, agentID)
}

// agentZitiOverlayEnabled reports whether newly-enrolled agents should be issued
// a Ziti (OpenZiti) enrollment JWT. This requires the controller to be reachable
// FROM THE AGENT'S NETWORK and to advertise a publicly-resolvable address whose
// cert matches the enrollment signer — a deployment fact only the operator knows.
//
// Defaults to false: a local-dev controller (e.g. advertising a *.localtest.me /
// localhost address, or with its edge port unpublished) cannot complete a remote
// one-time-token enrollment, and handing agents an unusable JWT only surfaces a
// confusing "crypto/rsa: verification error" on every enroll. The agent works
// fully over HTTPS without it. Operators running a publicly-reachable controller
// opt in with ZITI_AGENT_OVERLAY_ENABLED=true.
// agentZitiOverlayEnabled is on unless ZITI_AGENT_OVERLAY_ENABLED says no.
// It defaulted to off, so most enrolled agents had no overlay identity at
// all; a device that cannot dial is a device the policy cannot reach.
func agentZitiOverlayEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZITI_AGENT_OVERLAY_ENABLED"))) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// HandleEnroll validates the Authorization header, validates the enrollment token
// against agent_enrollment_tokens, persists the new agent to the database,
// optionally creates a Ziti identity, and returns enrollment credentials.
// When the DB is unavailable, it falls back to accepting any non-empty token (dev mode).
func (h *AgentAPIHandler) HandleEnroll(c *gin.Context) {
	// Parse optional device info + enrollment-session code from the body first.
	enrollReq := readEnrollRequest(c)

	// The bearer token may arrive in the Authorization header (classic/MDM) or as
	// the `code` field (unified deep-link / short-code onboarding).
	token := c.GetHeader("Authorization")
	if len(token) > 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = token[7:]
	}
	if token == "" {
		token = strings.TrimSpace(enrollReq.Code)
	}
	if token == "" {
		c.JSON(401, gin.H{"error": "enrollment token required"})
		return
	}

	// Redeem the enrollment token against the database when configured. The
	// redeemer (enrollment_token_redeem.go) is shared with the dark-mode route:
	// it refuses unknown, revoked, expired and already-spent tokens, and spends
	// a single-use token -- exactly once, as a claim -- before credentials are
	// minted, so a failure to mint cannot leak a still-usable token and two
	// devices presenting the same token cannot both be enrolled.
	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		incomingHash := sha256Hex(token)

		tok, err := redeemEnrollmentToken(ctx, h.db.Pool, token)
		var refusal enrollError
		switch {
		case errors.As(err, &refusal):
			h.logger.Warn("HandleEnroll: enrollment token refused", zap.String("reason", refusal.msg))
			c.JSON(http.StatusUnauthorized, gin.H{"error": refusal.msg})
			return
		case err != nil:
			// Not a refusal: the database could not answer or could not spend
			// the token. The token was not redeemed, so no credential is minted.
			h.logger.Error("HandleEnroll: enrollment token could not be redeemed", zap.Error(err))
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "enrollment token could not be redeemed"})
			return
		}
		tokenID, reusable := tok.ID, tok.Reusable
		enrollReq.enrolledWithTokenID = tok.ID
		enrollReq.tokenTags = tok.DefaultTags
		// The token's tenant is the device's tenant (v197). From here on every
		// fleet query in this request is scoped to it; nothing below bypasses.
		ctx = orgctx.With(ctx, orgctx.Org{ID: tok.OrgID})

		// Correlate to a unified enrollment session (short code / QR / deep-link).
		// A session ties this token to the user who created it from an MFA-verified
		// console session, enabling risk-based device auto-trust.
		sess := h.lookupEnrollmentSession(ctx, incomingHash)
		method := "token"
		enrolledBy := ""
		if sess != nil {
			method = "session"
			enrolledBy = sess.CreatedByUID
		}

		creds, err := h.issueAgentCredentials(ctx, enrollReq, method, enrolledBy, tok.OrgID)
		var revoked revokedAgentError
		if errors.As(err, &revoked) {
			// A single-use token stays spent: the redeemer claims it before
			// anything is minted, by design, and the refusal does not hand back
			// a token that was presented for a revoked machine. An enrollment
			// session it came from stays pending until it expires.
			detail := fmt.Sprintf("(method=%s token_id=%s)", method, tokenID)
			if enrolledBy != "" {
				detail = fmt.Sprintf("(method=%s token_id=%s user=%s)", method, tokenID, enrolledBy)
			}
			h.refuseRevokedReenrolment(c, tok.OrgID, revoked, detail)
			return
		}
		var owned ownedAgentError
		if errors.As(err, &owned) {
			h.refuseOwnedReenrolment(c, tok.OrgID, owned,
				fmt.Sprintf("(method=%s token_id=%s user=%s)", method, tokenID, enrolledBy))
			return
		}

		// Track the most recent enrolling agent (single-use tokens only; a
		// reusable token enrolls many, so this field is left for the last one).
		if !reusable {
			// Bookkeeping, not a control -- the single-use property is enforced
			// by the used_at claim in redeemEnrollmentToken. Still worth saying when it
			// does not happen, so a token whose enrolling agent is unknown has
			// a reason in the log rather than a blank column.
			if _, err := h.db.Pool.Exec(ctx,
				`UPDATE agent_enrollment_tokens SET used_by_agent = $1 WHERE id = $2 AND org_id = $3`,
				creds.AgentID, tokenID, tok.OrgID); err != nil {
				h.logger.Warn("could not record which agent redeemed the enrollment token", zap.Error(err))
			}
		}

		enrollExtra := gin.H{}
		if h.setAgentDeviceKey(ctx, creds.AgentID, enrollReq.DeviceKey) {
			enrollExtra["device_key_bound"] = true
		}
		if sess != nil {
			// Enroll-time auto-trust. No posture report exists yet, so postureOK is
			// false — when posture is required this defers trust to a later report
			// or admin approval. Trust derives from the server-verified session's
			// MFA state, never from agent-supplied request data.
			trusted, mode := decideAutoTrust(h.cfg(), h.logger, sess.MFAVerified, false, sess.OrgID)
			h.linkAgentToKnownDevice(ctx, c.ClientIP(), creds.AgentID, creds.DeviceID, sess.CreatedByUID, sess.OrgID, enrollReq, trusted)
			h.markEnrollmentSessionEnrolled(ctx, sess.ID, sess.OrgID, creds.AgentID, creds.DeviceID, trusted)
			h.logger.Info("enrollment session redeemed",
				zap.String("agent_id", creds.AgentID), zap.Bool("auto_trusted", trusted),
				zap.String("autotrust_mode", mode))
			// FastPass convergence: mint a push-enrollment ticket bound to this
			// enrolled device so the phone can self-register as a push-MFA approver
			// in one step (no separate login). The ticket carries the enrollment's
			// server-verified user/org and its auto-trust decision; the client
			// completes at push_enroll_path with its FCM token.
			for k, v := range h.mintPushEnrollExtra(ctx, sess, creds, trusted) {
				enrollExtra[k] = v
			}
		}

		writeEnrollResponse(c, creds, method, enrollExtra)
		h.logAuditEvent("agent.enrolled", creds.AgentID, "success", "method="+method)
		h.logAuditEventToDB(ctx, "agent.enrolled", creds.AgentID, "success", "method="+method)
		return
	}

	// No database: the branch that accepts ANY non-empty token and mints a
	// working agent credential for it.
	//
	// It is latent rather than live — cmd/access-service fatals without
	// database_url, so a shipped binary never reaches here — and that is
	// exactly why it needs a gate rather than a comment. The thing that keeps
	// it unreachable is a startup check in a different package; a refactor that
	// makes the pool optional, or a handler constructed without one in a new
	// caller, arms an unauthenticated enrolment endpoint silently.
	//
	// So it is now allowed only where it is meant to be used, and refused
	// everywhere else including when no config is present at all: a gate whose
	// safe state depends on someone having wired configuration is not a gate.
	if cfg := h.cfg(); cfg == nil || !cfg.IsDevelopment() {
		env := "(no config)"
		if cfg != nil {
			env = cfg.Environment
		}
		h.logger.Error("SECURITY: agent enrolment reached the no-database fallback outside development; refusing",
			zap.String("environment", env))
		h.logAuditEvent("agent.enroll_denied", "", "denied", "no-db fallback refused outside development")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "enrollment is unavailable: the service has no database configured",
		})
		return
	}

	// With no database there is no agent row, so nothing can have been revoked
	// and issueAgentCredentials has nothing to refuse.
	creds, _ := h.issueAgentCredentials(c.Request.Context(), enrollReq, "token", "", "")
	writeEnrollResponse(c, creds, "token", nil)
	h.logAuditEvent("agent.enrolled", creds.AgentID, "success", "method=token (no-db, development only)")
}

// writeEnrollResponse serializes the agent credentials into the standard
// enrollment response shape that all enrollment paths share. extra carries
// optional path-specific fields (e.g. the push-enrollment ticket from the
// enrollment-session path); nil is fine.
func writeEnrollResponse(c *gin.Context, creds issuedAgentCredentials, method string, extra gin.H) {
	response := gin.H{
		"agent_id":          creds.AgentID,
		"device_id":         creds.DeviceID,
		"auth_token":        creds.AuthToken,
		"status":            creds.Status,
		"enrollment_method": method,
		"enrolled_at":       time.Now().UTC().Format(time.RFC3339),
	}
	if creds.ZitiJWT != "" {
		response["ziti_jwt"] = creds.ZitiJWT
	}
	// Tell the agent which Ziti service fronts the base agent API so it can route
	// config/report/consent over the overlay. Advertised whenever the agent has a
	// Ziti identity (even when re-enrolling without a fresh JWT), so a device that
	// enrolled its identity earlier still learns the service to dial.
	if creds.ZitiService != "" {
		response["ziti_service"] = creds.ZitiService
	}
	for k, v := range extra {
		response[k] = v
	}
	c.JSON(http.StatusOK, response)
}

// pushEnrollCompletePath is the public identity-service route the client POSTs
// its FCM token + ticket to, to finish push-approver registration.
const pushEnrollCompletePath = "/api/v1/identity/mfa/push/enroll/complete"

// mintPushEnrollExtra mints a push-enrollment ticket for a freshly-enrolled,
// session-backed device and returns the response fields the client needs to
// complete push-approver registration. Best-effort: on any failure (no Redis,
// mint error) it returns nil and enrollment proceeds without the ticket.
func (h *AgentAPIHandler) mintPushEnrollExtra(ctx context.Context, sess *enrollmentSession, creds issuedAgentCredentials, trusted bool) gin.H {
	if h.redis == nil {
		return nil
	}
	tok, err := pushenroll.Mint(ctx, h.redis, pushenroll.TicketData{
		UserID:              sess.CreatedByUID,
		OrgID:               sess.OrgID,
		Trusted:             trusted,
		AgentID:             creds.AgentID,
		DeviceID:            creds.DeviceID,
		EnrollmentSessionID: sess.ID,
	}, pushenroll.DefaultTTL)
	if err != nil {
		h.logger.Warn("push-enroll ticket mint failed",
			zap.String("agent_id", creds.AgentID), zap.Error(err))
		return nil
	}
	return gin.H{
		"push_enroll_token":      tok,
		"push_enroll_path":       pushEnrollCompletePath,
		"push_enroll_expires_in": int(pushenroll.DefaultTTL.Seconds()),
	}
}

// HandleEnrollOAuth enrolls an agent on behalf of an authenticated OpenIDX
// user. The route MUST sit behind middleware.Auth so that c.Get("user_id")
// returns the OIDC subject of a valid JWT. The agent inherits the user's
// identity for governance lookups (compliance per-user, BYOD flows, etc.).
func (h *AgentAPIHandler) HandleEnrollOAuth(c *gin.Context) {
	userIDRaw, ok := c.Get("user_id")
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_id missing from auth context"})
		return
	}
	userID, _ := userIDRaw.(string)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_id missing from auth context"})
		return
	}

	// The token must have been issued for device enrolment. A console session
	// token carries openid/profile/email and nothing more; accepting it here
	// meant any signed-in browser -- or anything holding its token -- could
	// register a device against the user. The seeded enrolment clients (v184,
	// openidx-agent-android) are granted agent.enroll; browser clients are not.
	if !tokenScopeAllows(c, enrollScope) {
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "insufficient_scope",
			"error_description": "enrolling a device needs a token issued with the " + enrollScope + " scope",
		})
		return
	}

	enrollReq := readEnrollRequest(c)

	org, _ := orgctx.From(c.Request.Context())
	// Same auto-trust decision the enrollment-session path makes: MFA-verified
	// (read from the token's amr, which the middleware exposes) and, when the
	// operator requires it, a compliant posture -- which an enrolment cannot
	// carry yet, so under DEVICE_AUTOTRUST_REQUIRE_POSTURE this stays pending
	// until the first report. Before this the OAuth path passed a literal
	// false: safe, and silently unlike the path next to it.
	trusted, mode := decideAutoTrust(h.cfg(), h.logger, amrIndicatesMFA(c.GetStringSlice("amr")), false, org.ID)

	creds, err := h.issueAgentCredentials(c.Request.Context(), enrollReq, "oauth", userID, org.ID)
	var revoked revokedAgentError
	if errors.As(err, &revoked) {
		// Refused before the known-device link and the token binding below:
		// neither may attach a revoked machine to this user.
		h.refuseRevokedReenrolment(c, org.ID, revoked,
			"(method=oauth user="+logsafe.Clean(userID)+")")
		return
	}
	var owned ownedAgentError
	if errors.As(err, &owned) {
		h.refuseOwnedReenrolment(c, org.ID, owned,
			"(method=oauth user="+logsafe.Clean(userID)+")")
		return
	}

	// Converge the two device registries: a user-bound enrollment means we know
	// which OpenIDX user owns this machine, so mirror it into the IAM
	// device-trust registry (known_devices) and link the agent row to it. This
	// is the join point that lets device trust (IAM) and device compliance
	// (Ziti posture) be reconciled per physical device. Best-effort: a failure
	// here never blocks enrollment.
	h.linkAgentToKnownDevice(c.Request.Context(), c.ClientIP(), creds.AgentID, creds.DeviceID, userID, org.ID, enrollReq, trusted)

	// Bind the session that enrolled this device to the device (v185), so
	// revoking it revokes the tokens too. The Android agent signs in first and
	// enrols second with the token that sign-in produced, so its refresh family
	// already exists here and the server -- not the client -- knows both halves:
	// the session comes from the bearer's own sid claim, the agent from the row
	// just written. This is the enrolment path's counterpart to the agent_id a
	// desktop client names at the token exchange.
	h.bindSessionTokensToAgent(c.Request.Context(), c.GetString("session_id"), userID, org.ID, creds.AgentID)

	writeEnrollResponse(c, creds, "oauth", nil)

	detail := fmt.Sprintf("method=oauth user=%s auto_trusted=%t autotrust_mode=%s", userID, trusted, mode)
	h.logAuditEvent("agent.enrolled", creds.AgentID, "success", detail)
	h.logAuditEventToDB(c.Request.Context(), "agent.enrolled", creds.AgentID, "success", detail)
}

// enrollScope is the OAuth scope a token must carry to enroll a device through
// /agent/enroll/oauth. It is granted to the native enrolment clients by
// migration (v184) and to nothing else by default.
const enrollScope = "agent.enroll"

// tokenScopeAllows reports whether the bearer's granted scope -- the
// space-delimited string the auth middleware copies from the token's "scope"
// claim -- includes want. A token with no scope claim allows nothing here.
func tokenScopeAllows(c *gin.Context, want string) bool {
	for _, s := range strings.Fields(c.GetString("scope")) {
		if s == want {
			return true
		}
	}
	return false
}

// bindSessionTokensToAgent stamps the enrolling session's refresh-token family
// with the agent it just enrolled, so a later device revoke can find it.
//
// Only the caller's OWN unbound, unrevoked chain is touched: the session id is
// the one in the bearer's sid claim, the user id is the subject of that same
// token, and the org is the request's. An already-bound row is left alone —
// re-enrolling a device must not steal another device's chain.
//
// Best-effort by design, and loud when it fails: enrolment has already
// succeeded and the credentials are on their way to the client, so a failure
// here must not turn into a 500. What it costs is that this session's tokens
// survive a revoke of this device, which is worth a warning in the log.
func (h *AgentAPIHandler) bindSessionTokensToAgent(ctx context.Context, sessionID, userID, orgID, agentID string) {
	if h.db == nil || h.db.Pool == nil || sessionID == "" || userID == "" || orgID == "" || agentID == "" {
		return
	}
	// session_id is a UUID column and the sid claim is a string; comparing as
	// text keeps a malformed claim a no-match rather than a query error.
	tag, err := h.db.Pool.Exec(ctx, `
		UPDATE oauth_refresh_tokens SET agent_id = $1
		 WHERE session_id::text = $2 AND user_id = $3 AND org_id = $4
		   AND agent_id IS NULL AND revoked_at IS NULL`,
		agentID, sessionID, userID, orgID)
	if err != nil {
		h.logger.Warn("enroll: binding the session's refresh tokens to the agent failed; revoking this device will not revoke them",
			zap.String("agent_id", logsafe.Clean(agentID)), zap.Error(err))
		return
	}
	h.logger.Info("enroll: bound refresh tokens to the enrolled device",
		zap.String("agent_id", logsafe.Clean(agentID)),
		zap.Int64("tokens_bound", tag.RowsAffected()))
}

// linkAgentToKnownDevice upserts a known_devices row for a user-bound agent
// enrollment and links the enrolled_agents row to it (migration v80's
// known_device_id). The fingerprint is namespaced as "agent:<device_id>" so it
// never collides with a browser fingerprint. `trusted` is the risk-based
// auto-trust decision (see decideAutoTrust); on re-enroll trust only ever
// upgrades, never downgrades. Callers pass the org + client IP explicitly so
// this works from both the OAuth path and the public enrollment-session path.
// No-op (logged) when orgID is empty or the DB is absent.
func (h *AgentAPIHandler) linkAgentToKnownDevice(ctx context.Context, clientIP, agentID, deviceID, userID, orgID string, req enrollRequest, trusted bool) {
	if h.db == nil || h.db.Pool == nil || orgID == "" {
		return
	}
	// known_devices is org-scoped under FORCE RLS. This runs from the public
	// enrollment-session path (no tenant JWT → empty org GUC) as well as the
	// OAuth path, so write under a bypass context with the explicit orgID — safe:
	// the row is keyed by (user_id, fingerprint) and stamped with the caller's
	// own org.
	wctx := orgctx.WithBypassRLS(ctx)

	fingerprint := "agent:" + deviceID
	name := req.Hostname
	if name == "" {
		if p := normalizePlatform(req.Platform); p != "unknown" {
			name = p + " agent"
		} else {
			name = "OpenIDX agent"
		}
	}
	userAgent := strings.TrimSpace(strings.Join([]string{req.OS, req.Arch, req.Platform}, " "))

	var knownDeviceID string
	err := h.db.Pool.QueryRow(wctx, `
		INSERT INTO known_devices (id, user_id, fingerprint, name, ip_address, user_agent, trusted, device_type, created_at, org_id)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $7, 'agent', NOW(), $6)
		ON CONFLICT (user_id, fingerprint) DO UPDATE
		SET name = EXCLUDED.name, ip_address = EXCLUDED.ip_address,
		    user_agent = EXCLUDED.user_agent, last_seen_at = NOW(), org_id = EXCLUDED.org_id,
		    trusted = known_devices.trusted OR EXCLUDED.trusted
		RETURNING id`,
		userID, fingerprint, name, clientIP, userAgent, orgID, trusted,
	).Scan(&knownDeviceID)
	if err != nil {
		h.logger.Warn("agent device link: known_devices upsert failed",
			zap.String("agent_id", agentID), zap.Error(err))
		return
	}

	if _, err := h.db.Pool.Exec(wctx,
		`UPDATE enrolled_agents SET known_device_id = $1 WHERE agent_id = $2 AND org_id = $3`,
		knownDeviceID, agentID, orgID); err != nil {
		h.logger.Warn("agent device link: enrolled_agents update failed",
			zap.String("agent_id", agentID), zap.Error(err))
		return
	}
	h.logger.Info("Linked enrolled agent to IAM known device",
		zap.String("agent_id", agentID), zap.String("known_device_id", knownDeviceID))
}

// sha256Hex returns the lowercase hex-encoded SHA-256 digest of s.
func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// agentReport is the JSON body accepted by HandleReport.
type agentReport struct {
	AgentID  string        `json:"agent_id"`
	DeviceID string        `json:"device_id"`
	Results  []checkResult `json:"results"`
	// TunnelStatus is the OpenZiti tunneler's state as the agent sees it;
	// optional, absent from agents that do not run one (tunnel_status.go).
	TunnelStatus *agentTunnelStatus `json:"tunnel_status,omitempty"`
	// LoggedOnUser is the interactive Windows session user (UPN) the tray
	// told the service about; optional. Read only under claim_mode
	// logged_on_user, and only to claim an ownerless device.
	LoggedOnUser string `json:"logged_on_user,omitempty"`
	// AgentVersion is the build the device runs; UpdateResult the outcome of
	// its last update attempt (agent_updates.go). Both optional.
	AgentVersion string             `json:"agent_version,omitempty"`
	UpdateResult *agentUpdateResult `json:"update_result,omitempty"`
	// SignsRequests is true from an agent that signs every request it makes
	// with the device key, not its reports only (agent_request_signature.go).
	SignsRequests bool `json:"signs_requests,omitempty"`
}

// checkResult represents a single posture check sent by the agent.
//
// The two shipped agents put the outcome in different places. The Android
// agent nests it under "result" (agent-android/core ServerApi.kt
// PostureCheckResult). The Go agent sends status, score, message, remediation
// and details flat, beside check_type (agent/internal/agent/agent.go
// engineResult). Only the nested shape used to be decoded, so every Go-agent
// result arrived with an empty status and a score of 0. The flat fields are
// decoded as well, and normalizeCheckResult folds them into Result; nothing
// else reads them.
type checkResult struct {
	CheckType string            `json:"check_type"`
	Severity  string            `json:"severity"`
	Result    checkResultDetail `json:"result"`
	RanAt     string            `json:"ran_at"`

	Status      string                 `json:"status,omitempty"`
	Score       float64                `json:"score,omitempty"`
	Message     string                 `json:"message,omitempty"`
	Remediation string                 `json:"remediation,omitempty"`
	Details     map[string]interface{} `json:"details,omitempty"`
}

// normalizeCheckResult returns r with its outcome in r.Result, whichever of
// the two shapes the agent sent.
//
// A nested result that carries a status always wins, so an Android report is
// read exactly as before even if it also carries stray top-level fields. The
// flat fields are used only when the nested status is empty and the flat
// status is not: the status is what every decision in HandleReport reads, and
// a result with no status anywhere must stay an empty result rather than
// become a pass on the strength of a bare score.
func normalizeCheckResult(r checkResult) checkResult {
	if r.Result.Status != "" || r.Status == "" {
		return r
	}
	r.Result = checkResultDetail{
		Status:      r.Status,
		Score:       r.Score,
		Details:     r.Details,
		Message:     r.Message,
		Remediation: r.Remediation,
	}
	return r
}

// checkResultDetail carries the outcome of a posture check.
type checkResultDetail struct {
	Status      string                 `json:"status"`
	Score       float64                `json:"score"`
	Details     map[string]interface{} `json:"details,omitempty"`
	Message     string                 `json:"message,omitempty"`
	Remediation string                 `json:"remediation,omitempty"`
}

// severityWeight maps severity levels to their scoring weights.
var severityWeight = map[string]float64{
	"critical": 4,
	"high":     3,
	"medium":   2,
	"low":      1,
}

// enforcementAction returns the enforcement action for a given severity and status.
func enforcementAction(severity, status string) string {
	if status != "fail" {
		return "none"
	}
	switch severity {
	case "critical":
		return "revoke"
	case "high":
		return "grace"
	case "medium":
		return "alert"
	default:
		return "none"
	}
}

// bridgeDevicePostureResult mirrors one agent posture result into
// device_posture_results — the table the access-proxy posture enforcement reads
// (agents only write agent_posture_results, so without this every posture check
// fails closed for lack of data). It keys on the enrolling user's Ziti identity
// (ziti_identities.id, a uuid), because the enforcement reader resolves posture
// by the session user's identity, so the bridged row is the one it looks up.
// Best-effort: a failure is logged and never fails the agent report.
func (h *AgentAPIHandler) bridgeDevicePostureResult(ctx context.Context, agentID, checkType, status string, detailsJSON []byte) {
	if h.db == nil || h.db.Pool == nil {
		return
	}
	// Bypass RLS: public agent-report callback carries no tenant context; the
	// reads/writes key on the agent's own globally-unique identity.
	ctx = orgctx.WithBypassRLS(ctx)
	var identityID string
	//orgscope:ignore posture bridge resolves the reporting agent's own Ziti identity by globally-unique agent_id within the agent's own tenant (data plane)
	if err := h.db.Pool.QueryRow(ctx, `
		SELECT zi.id::text FROM ziti_identities zi
		JOIN enrolled_agents ea ON ea.enrolled_by_user_id = zi.user_id AND ea.org_id = zi.org_id
		WHERE ea.agent_id = $1 LIMIT 1`, agentID).Scan(&identityID); err != nil {
		h.logger.Debug("posture bridge: no Ziti identity for agent's enrolling user",
			zap.String("agent_id", agentID), zap.Error(err))
		return
	}
	var checkID, orgID string
	if err := h.db.Pool.QueryRow(ctx, `
		SELECT id::text, COALESCE(org_id::text, '') FROM posture_checks
		WHERE check_type = $1 AND enabled ORDER BY id LIMIT 1`, checkType).Scan(&checkID, &orgID); err != nil {
		h.logger.Debug("posture bridge: no enabled posture_check for check_type",
			zap.String("check_type", checkType), zap.Error(err))
		return
	}
	if _, err := h.db.Pool.Exec(ctx, `
		INSERT INTO device_posture_results (id, identity_id, check_id, passed, details, checked_at, expires_at, org_id)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, NOW(), NOW() + INTERVAL '24 hours', NULLIF($5,'')::uuid)
		ON CONFLICT (identity_id, check_id) DO UPDATE SET
			passed = EXCLUDED.passed, details = EXCLUDED.details,
			checked_at = NOW(), expires_at = EXCLUDED.expires_at`,
		identityID, checkID, status == "pass", string(detailsJSON), orgID); err != nil {
		h.logger.Warn("posture bridge: failed to write device_posture_results",
			zap.String("agent_id", agentID), zap.String("check_type", checkType), zap.Error(err))
	}
}

// HandleReport accepts a status report from an enrolled agent, persists posture
// results, updates the agent's compliance score, and returns 202 Accepted.
func (h *AgentAPIHandler) HandleReport(c *gin.Context) {
	// Authenticate FIRST, before the body is read: this route is public, and
	// everything below writes posture rows, moves the agent's compliance verdict
	// and drives its Ziti tier.
	agentID, ok := h.requireEnrolledAgent(c)
	if !ok {
		return
	}

	// Read whole: a device that holds a key signs the exact bytes it sent.
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxAgentReportBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read body"})
		return
	}
	if !h.requireDeviceSignature(c, agentID, body) {
		return
	}
	var report agentReport
	if len(body) > 0 {
		if err := json.Unmarshal(body, &report); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to parse body"})
			return
		}
	}

	// The authenticated id is the subject, always. It used to be read from the
	// JSON body with the header only as a fallback, so a body field decided
	// whose posture this was — which, once the credential is checked, would let
	// any enrolled agent file a report against any other agent's id. Both
	// shipped agents put the same value in both places, so a disagreement is
	// not a client the product has; it is refused rather than silently ignored.
	if report.AgentID != "" && report.AgentID != agentID {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "agent_id in the body does not match the authenticated agent"})
		return
	}
	if c.GetBool(ctxAgentRequestSigned) && !report.SignsRequests {
		h.recordSignsRequests(c.Request.Context(), agentID, false)
	}

	h.logger.Info("agent report received",
		logsafe.String("agent_id", agentID),
		zap.Int("result_count", len(report.Results)),
	)

	type actionEntry struct {
		CheckType string `json:"check_type"`
		Action    string `json:"action"`
	}

	var (
		enforcementActions []actionEntry
		weightSum          float64
		scoreSum           float64
		hasCriticalFail    bool
		hasHighFail        bool
	)

	for _, r := range report.Results {
		// Read the Go agent's flat result and the Android agent's nested one
		// the same way before anything below looks at r.Result.
		r = normalizeCheckResult(r)

		// Server-side Play Integrity verification — rewrite r when the
		// posture-check result is a play_integrity token so the persisted
		// row records the decoded verdict (and the strict pass/fail
		// that the policy decided) instead of the opaque agent-supplied
		// token. Other check types pass through untouched.
		if r.CheckType == "play_integrity" {
			r = h.verifyPlayIntegrityResult(c.Request.Context(), agentID, r)
		}

		action := enforcementAction(r.Severity, r.Result.Status)
		enforcementActions = append(enforcementActions, actionEntry{
			CheckType: r.CheckType,
			Action:    action,
		})

		if action == "revoke" {
			hasCriticalFail = true
		}
		if action == "grace" {
			hasHighFail = true
		}

		w := severityWeight[r.Severity]
		if w == 0 {
			w = 1
		}
		weightSum += w
		scoreSum += w * r.Result.Score

		// Persist each posture check result to the database.
		if h.db != nil && h.db.Pool != nil {
			ctx := c.Request.Context()
			detailsJSON, _ := json.Marshal(r.Result.Details)
			enforced := action != "none"
			_, dbErr := h.db.Pool.Exec(ctx, `
				INSERT INTO agent_posture_results
					(agent_id, check_type, status, score, severity, details, message,
					 reported_at, expires_at, enforced, enforcement_action, org_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NOW() + INTERVAL '24 hours', $8, $9, $10)
			`, agentID, r.CheckType, r.Result.Status, r.Result.Score, r.Severity,
				string(detailsJSON), r.Result.Message, enforced, action, orgIDFrom(ctx))
			h.bridgeDevicePostureResult(ctx, agentID, r.CheckType, r.Result.Status, detailsJSON)
			if dbErr != nil {
				h.logger.Warn("Failed to persist posture result",
					logsafe.String("agent_id", agentID),
					zap.String("check_type", r.CheckType),
					zap.Error(dbErr))
			}
		}
	}

	// Compute weighted compliance score (0.0–1.0 range expected from agents).
	var complianceScore float64
	if weightSum > 0 {
		complianceScore = scoreSum / weightSum
	}
	// Clamp to the documented 0.0-1.0 range. A misbehaving agent that reports a
	// per-check score outside [0,1] must not persist an out-of-range value: the
	// console multiplies by 100 to render a percent, so a stored >1 shows as
	// nonsense like "10000%". Migration v128 normalized existing rows; this keeps
	// the write path from re-introducing them.
	if complianceScore < 0 {
		complianceScore = 0
	} else if complianceScore > 1 {
		complianceScore = 1
	}

	// Determine compliance status.
	complianceStatus := "unknown"
	switch {
	case hasCriticalFail:
		complianceStatus = "non_compliant"
	case hasHighFail:
		complianceStatus = "grace_period"
	case complianceScore >= 0.8:
		complianceStatus = "compliant"
	}

	// Update enrolled_agents with the latest compliance information.
	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		now := time.Now().UTC()
		_, dbErr := h.db.Pool.Exec(ctx, `
			UPDATE enrolled_agents
			SET compliance_score = $1,
			    compliance_status = $2,
			    last_seen_at = $3,
			    last_report_at = $3
			WHERE agent_id = $4 AND org_id = $5
		`, complianceScore, complianceStatus, now, agentID, orgIDFrom(ctx))
		if dbErr != nil {
			h.logger.Warn("Failed to update agent compliance",
				logsafe.String("agent_id", agentID),
				zap.Error(dbErr))
		}
		// A report is the device checking in, so the push approver this agent
		// registered (migration v135's agent_id link) has been seen too. It is
		// what keeps an enrolled phone that is rarely asked to approve from
		// looking dead to the login and the identity-service sweep. A device
		// the sweep already disabled stays disabled: it comes back by
		// registering again, not by a report.
		if _, seenErr := h.db.Pool.Exec(ctx, `
			UPDATE mfa_push_devices SET last_seen_at = $1
			 WHERE agent_id = $2 AND org_id = $3 AND COALESCE(enabled, false)`,
			now, agentID, orgIDFrom(ctx)); seenErr != nil {
			h.logger.Warn("Failed to record the linked push device as seen",
				logsafe.String("agent_id", agentID), zap.Error(seenErr))
		}
	}

	h.recordTunnelStatus(c.Request.Context(), agentID, report.TunnelStatus)
	h.recordAgentVersion(c.Request.Context(), agentID, report.AgentVersion, report.UpdateResult)
	// claim_mode logged_on_user: an ownerless device becomes the session
	// user's when the directory knows them (agent_claim.go).
	if report.LoggedOnUser != "" {
		h.claimByLoggedOnUser(c.Request.Context(), c.ClientIP(), agentID, report.LoggedOnUser)
	}

	h.logAuditEvent("agent.report", agentID, "success", fmt.Sprintf("score=%.2f", complianceScore))
	h.logAuditEventToDB(c.Request.Context(), "agent.report", agentID, "success", fmt.Sprintf("score=%.2f", complianceScore))

	// Drive the phone's Ziti tier from posture: a compliant report grants the
	// `device-trusted` attribute (Tier-2: remote/PAM + admin surfaces), a failing
	// one removes it (back to the Tier-1 minimum). Flag-gated + best-effort so it
	// never fails the report and is inert unless explicitly enabled.
	h.applyPostureDeviceTrust(c.Request.Context(), agentID, complianceStatus)

	// The answer carries the tunnel policy too, so a policy change reaches a
	// device at its next report as well as at its next config sync.
	resp := gin.H{
		"status":              "accepted",
		"compliance_score":    complianceScore,
		"enforcement_actions": enforcementActions,
	}
	// The same gate as /agent/config: only an active agent gets it.
	if p := h.policyForActiveAgent(c.Request.Context(), agentID); p != nil {
		resp["org_network_policy"] = p
	}
	c.JSON(http.StatusAccepted, resp)
}

// applyPostureDeviceTrust upgrades/downgrades an enrolled device's Ziti tier from
// its latest posture verdict. When posture is compliant the phone's Ziti identity
// gains the `device-trusted` role attribute (the Tier-2 gate the reconciler's
// dial policies require for remote/PAM + admin surfaces); when it is not, the
// attribute is removed so the device falls back to the Tier-1 minimum.
//
// Controlled by config.PostureDeviceTrustGate:
//   - "off"     : no-op (default; posture recorded but never touches Ziti attrs).
//   - "observe" : log the decision but do not modify attributes.
//   - "enforce" : add/remove the attribute on the controller.
//
// Best-effort: any lookup/patch error is logged and swallowed so an agent report
// always succeeds. Idempotent: only patches when the attribute set changes.
func (h *AgentAPIHandler) applyPostureDeviceTrust(ctx context.Context, agentID, complianceStatus string) {
	if h.zm == nil || h.zm.cfg == nil || h.db == nil || h.db.Pool == nil {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(h.zm.cfg.PostureDeviceTrustGate))
	if mode == "" || mode == "off" {
		return
	}
	rctx := orgctx.WithBypassRLS(ctx)
	// This device's identity, not its enrolling user's: trust is the
	// device's own attribute, from its own posture. The sync reads the
	// compliance the report just wrote, so the same code the poller runs
	// applies it and nothing overwrites it later.
	if err := h.zm.SyncDeviceIdentity(rctx, agentID); err != nil {
		h.logger.Warn("posture tier: device identity sync failed",
			zap.String("agent_id", agentID), zap.Error(err))
		return
	}
	if mode == "enforce" && complianceStatus != "compliant" {
		h.zm.SeverDeviceCircuits(rctx, agentID)
	}
	h.logger.Info("posture tier: device identity updated",
		zap.String("agent_id", agentID), zap.String("mode", mode), zap.String("compliance", complianceStatus))
}

func deviceTrustAttrs(attrs []string, wantTrusted bool) (next []string, changed bool) {
	const trustAttr = "device-trusted"
	has := false
	next = make([]string, 0, len(attrs)+1)
	for _, a := range attrs {
		if a == trustAttr {
			has = true
			if !wantTrusted {
				continue // drop it when downgrading
			}
		}
		next = append(next, a)
	}
	if wantTrusted && !has {
		next = append(next, trustAttr)
	}
	return next, has != wantTrusted
}

// verifyPlayIntegrityResult is invoked by HandleReport for every check
// result whose check_type is "play_integrity". It:
//
//  1. Extracts the agent-supplied integrity token from result.details.
//  2. Calls Google's decodeIntegrityToken via the configured verifier.
//  3. Replaces the token in result.details with the decoded verdict
//     (we never persist the raw token — it's a one-shot bearer credential
//     against Google's API).
//  4. Overrides result.status to pass/fail based on the policy stored in
//     posture_checks.parameters for this check_type.
//
// When the verifier isn't configured (dev mode), the original result is
// returned with a `verified=false` marker added to details and an audit
// event so admins notice they're trusting unverified attestations.
func (h *AgentAPIHandler) verifyPlayIntegrityResult(
	ctx context.Context,
	agentID string,
	r checkResult,
) checkResult {
	// The details are the device's to send or leave out, and the verdict is
	// written into them below.
	if r.Result.Details == nil {
		r.Result.Details = map[string]interface{}{}
	}

	// Pull the agent-supplied token out of the details map. Anything else
	// in the bag (nonce, version info) is preserved.
	token := ""
	if rawTok, ok := r.Result.Details["token"]; ok {
		if s, ok := rawTok.(string); ok {
			token = s
		}
	}

	// Always strip the raw token from what we persist; it's bearer-style
	// credential material against Google's API and has no value to anyone
	// looking at posture history later.
	delete(r.Result.Details, "token")

	if !h.playIntegrity.Enabled() {
		r.Result.Details["verified"] = false
		r.Result.Details["verifier_status"] = "disabled"
		h.logAuditEvent("agent.play_integrity.unverified", agentID, "warning",
			"verifier not configured")
		return r
	}

	if token == "" {
		r.Result.Details["verified"] = false
		r.Result.Details["verifier_status"] = "missing_token"
		r.Result.Status = "error"
		r.Result.Score = 0
		return r
	}

	verdict, err := h.playIntegrity.Verify(ctx, token)
	if err != nil {
		h.logger.Warn("play integrity verify failed",
			zap.String("agent_id", agentID), zap.Error(err))
		r.Result.Details["verified"] = false
		r.Result.Details["verifier_status"] = "rejected"
		r.Result.Details["verifier_error"] = err.Error()
		r.Result.Status = "fail"
		r.Result.Score = 0
		h.logAuditEvent("agent.play_integrity.rejected", agentID, "denied", err.Error())
		h.logAuditEventToDB(ctx, "agent.play_integrity.rejected", agentID, "denied", err.Error())
		return r
	}

	// Persist the decoded verdict so admins can audit later. Each verdict
	// field becomes its own map entry to keep the on-disk shape flat and
	// queryable.
	r.Result.Details["verified"] = true
	r.Result.Details["verifier_status"] = "ok"
	r.Result.Details["app_recognition_verdict"] = verdict.AppRecognitionVerdict
	r.Result.Details["device_recognition_verdict"] = verdict.DeviceRecognitionVerdict
	r.Result.Details["app_licensing_verdict"] = verdict.AccountActivity
	r.Result.Details["package_name"] = verdict.PackageName
	r.Result.Details["nonce"] = verdict.Nonce
	r.Result.Details["request_timestamp_ms"] = verdict.RequestTimestampMillis

	// Evaluate the policy stored against this check_type. Default policy is
	// the empty one (everything passes) so admins explicitly opt into
	// strictness by editing posture_checks.parameters.
	policy := h.loadIntegrityPolicy(ctx)
	if !policy.Pass(verdict) {
		r.Result.Status = "fail"
		r.Result.Score = 0
		r.Result.Details["policy_failed"] = true
		h.logAuditEvent("agent.play_integrity.policy_failed", agentID, "denied", "")
		h.logAuditEventToDB(ctx, "agent.play_integrity.policy_failed", agentID, "denied", "")
	} else {
		r.Result.Status = "pass"
		r.Result.Score = 1
	}
	return r
}

// loadIntegrityPolicy reads parameters from posture_checks for the
// play_integrity check_type and parses them as an IntegrityPolicy. Returns
// the zero policy on any error so a misconfigured DB row doesn't lock out
// every agent reporting today.
func (h *AgentAPIHandler) loadIntegrityPolicy(ctx context.Context) IntegrityPolicy {
	if h.db == nil || h.db.Pool == nil {
		return IntegrityPolicy{}
	}
	// Bypass RLS: install-wide posture policy loaded during an agent callback
	// that carries no tenant context.
	ctx = orgctx.WithBypassRLS(ctx)
	var raw []byte
	err := h.db.Pool.QueryRow(ctx,
		//orgscope:ignore agent posture-report verification; loads the install-wide play_integrity policy by check_type during an agent callback that carries no tenant context
		`
        SELECT COALESCE(parameters, '{}'::jsonb)
          FROM posture_checks
         WHERE check_type = 'play_integrity'
         LIMIT 1
    `).Scan(&raw)
	if err != nil {
		return IntegrityPolicy{}
	}
	var p IntegrityPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		h.logger.Warn("loadIntegrityPolicy: malformed parameters JSON", zap.Error(err))
		return IntegrityPolicy{}
	}
	return p
}

// agentCheck represents a single posture check in the agent configuration.
//
// The two shipped agents read different keys. The Android agent reads name
// and check_type (agent-android/core ServerApi.kt AgentCheckConfig). The Go
// agent reads type and params (agent/internal/checks/registry.go CheckConfig)
// and nothing else, so while only check_type was sent every check reached it
// with an empty type and ran as "unknown check type". Type is therefore set by
// every builder, to the same value as CheckType wherever that is set.
type agentCheck struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	CheckType string `json:"check_type,omitempty"`
	Type      string `json:"type,omitempty"`
	Severity  string `json:"severity,omitempty"`
	// Params is posture_checks.parameters, passed through unchanged for the
	// Go agent's checks to read (for example os_version's min_version). See
	// agentCheckParams for when it is left out.
	Params json.RawMessage `json:"params,omitempty"`
}

// agentCheckParams returns a posture check's stored parameters as they should
// be sent to the agent, or nil when there is nothing to send.
//
// Only a non-empty JSON object is sent. The Go agent decodes params into a
// map, and a value that is not an object would fail the decode of its whole
// config, not just this check, so a NULL column, "{}", an array, a scalar or
// malformed JSON all mean "no params".
func agentCheckParams(raw []byte) json.RawMessage {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return nil
	}
	return json.RawMessage(raw)
}

// agentConfigResponse is returned by HandleConfig. KioskPolicy is filled in
// for Android (and future iOS) clients when an enabled kiosk_policies row is
// assigned to the agent or a tag it carries; omitted otherwise so legacy
// (Go) agents that don't understand the field stay happy.
//
// RemoteSupport is filled when an admin has started a session targeting
// this agent but the agent hasn't connected to the signaling channel yet
// (or has reconnected mid-session). The agent uses this block to know
// where to dial the signaling WebSocket.
type agentConfigResponse struct {
	Checks            []agentCheck `json:"checks"`
	ReportInterval    string       `json:"report_interval"`
	EnforcementPolicy string       `json:"enforcement_policy,omitempty"`
	// EnrollmentStatus and DeviceTrusted are the device's own state, told to
	// the device.
	//
	// The server has always known both — this handler already branches on
	// status to decide which checks to send — and never said either out loud,
	// so a client could not tell "enrolled and waiting for an admin" from
	// "enrolled and working". The design's first rule is that a device earns
	// access by proving things and the user always sees which of those it has;
	// a client that cannot render the difference makes controlled access read
	// as broken. DeviceTrusted is the IAM device-trust flag on the linked
	// known_devices row (v80), which is what the overlay's #device-trusted
	// attribute follows.
	EnrollmentStatus string                  `json:"enrollment_status,omitempty"`
	DeviceTrusted    bool                    `json:"device_trusted"`
	KioskPolicy      *kioskPolicyRow         `json:"kiosk_policy,omitempty"`
	RemoteSupport    *agentRemoteSupportInfo `json:"remote_support,omitempty"`
	// WindowsAppDiscovery is present only when this agent is bound to a
	// windows_app_host (migration v120). It tells the agent to run the host-prep
	// script's -Report and POST the JSON back, so the app catalog auto-syncs.
	WindowsAppDiscovery *windowsAppDiscoveryJob `json:"windows_app_discovery,omitempty"`
	// OrgNetworkPolicy is the organization's tunnel policy with its version
	// (tunnel_policy.go). Omitted when it cannot be read, so the agent keeps
	// the last policy it had rather than falling back to the defaults.
	OrgNetworkPolicy *agentNetworkPolicy `json:"org_network_policy,omitempty"`
	// Update is the organization's update ring as it applies to this device
	// (agent_updates.go); only an active agent gets it.
	Update *agentUpdateBlock `json:"update,omitempty"`
	// Commands are fleet commands queued for this device, handed over once
	// (agent_commands.go).
	Commands []agentCommandDelivery `json:"commands,omitempty"`
	// Unclaimed is true for a device no person owns yet (enrolled with a
	// fleet token, never claimed), so the tray can offer "Sign in to claim"
	// (B8.11).
	Unclaimed bool `json:"unclaimed,omitempty"`
}

// writeActiveAgentConfig answers /agent/config for an agent HandleConfig read
// as active, with the organization's tunnel policy when policyForActiveAgent
// grants it.
func (h *AgentAPIHandler) writeActiveAgentConfig(c *gin.Context, agentID string, cfg agentConfigResponse) {
	cfg.OrgNetworkPolicy = h.policyForActiveAgent(c.Request.Context(), agentID)
	cfg.Unclaimed = h.agentUnclaimed(c.Request.Context(), agentID)
	cfg.Update = h.updateBlockFor(c.Request.Context(), agentID)
	// Only the process that runs commands (the service) takes them; the
	// tray syncs with the same credential and must not drain the queue. A
	// signature covers the query and not the header, so a signed request says
	// it in both.
	if c.GetHeader("X-Agent-Accept-Commands") == "1" &&
		(!c.GetBool(ctxAgentRequestSigned) || c.Query("commands") == "1") {
		cfg.Commands = h.deliverAgentCommands(c.Request.Context(), agentID)
	}
	c.JSON(http.StatusOK, cfg)
}

// policyForActiveAgent is the one gate on handing a device the tunnel
// policy, shared by /agent/config and the /agent/report answer. The policy
// carries the organization's corporate ranges, internal topology, so it goes
// only to an agent whose enrolment is active right now, read from its own
// row in its own organization: never to a pending, suspended or revoked one,
// one the server cannot find, or when the read fails (nil, and the agent
// keeps what it last had).
func (h *AgentAPIHandler) policyForActiveAgent(ctx context.Context, agentID string) *agentNetworkPolicy {
	if h.db == nil || h.db.Pool == nil || agentID == "" {
		return nil
	}
	orgID := orgIDFrom(ctx)
	if orgID == "" {
		return nil
	}
	var status string
	if err := h.db.Pool.QueryRow(ctx,
		`SELECT status FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgID).Scan(&status); err != nil || status != "active" {
		return nil
	}
	p, err := loadDeviceNetworkPolicy(ctx, h.db, orgID, agentID, h.conf != nil && h.conf.AccessAssignmentEnforce)
	if err != nil {
		h.logger.Warn("could not read the tunnel policy for an agent", zap.Error(err))
		return nil
	}
	return p
}

// windowsAppDiscoveryJob is the discovery hint handed to an agent bound to a
// Windows app host. The agent runs Prepare-OpenIDXAppHost.ps1 -Report and POSTs
// the emitted discoveryReport JSON to ReportPath (using its X-Agent-ID +
// X-Auth-Token), no more often than Interval.
type windowsAppDiscoveryJob struct {
	Enabled    bool   `json:"enabled"`
	ReportPath string `json:"report_path"`
	Interval   string `json:"interval"`
}

// windowsAppDiscoveryForAgent returns a discovery job when the agent is bound to
// a windows_app_host, or nil otherwise. Best-effort: any lookup error yields nil
// so config delivery is never blocked by it.
func (h *AgentAPIHandler) windowsAppDiscoveryForAgent(ctx context.Context, agentID string) *windowsAppDiscoveryJob {
	if h.db == nil || h.db.Pool == nil {
		return nil
	}
	var bound bool
	if err := h.db.Pool.QueryRow(ctx,
		`SELECT windows_app_host_entry_id IS NOT NULL FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgIDFrom(ctx)).Scan(&bound); err != nil || !bound {
		return nil
	}
	return &windowsAppDiscoveryJob{
		Enabled:    true,
		ReportPath: "/api/v1/access/agent/windows-apps/report",
		Interval:   "1h",
	}
}

// agentRemoteSupportInfo tells an agent how to join an in-flight session.
// Recording is the wire signal the device uses to upgrade its consent
// banner: when true, the foreground service shows "OpenIDX admin is
// recording this device" instead of the standard "viewing / controlling"
// text.
type agentRemoteSupportInfo struct {
	SessionID  string          `json:"session_id"`
	Mode       string          `json:"mode"`
	WSPath     string          `json:"ws_path"`
	ICEServers json.RawMessage `json:"ice_servers,omitempty"`
	Recording  bool            `json:"recording"`
	// ConsentRequired tells the device it must Allow the session before the
	// admin can view/control; ConsentStatus is the current decision
	// ('pending'|'granted'|'denied'). ConsentPath is where the device POSTs its
	// grant/deny decision.
	ConsentRequired bool   `json:"consent_required"`
	ConsentStatus   string `json:"consent_status,omitempty"`
	ConsentPath     string `json:"consent_path,omitempty"`
	// ZitiService, when non-empty, is the Ziti overlay service the device should
	// dial to reach the signaling broker (zero-trust, no public port). The
	// device opens the same WSPath over that overlay connection. Empty = dial
	// the public WSS via ServerURL (same-LAN / edge fallback).
	ZitiService string `json:"ziti_service,omitempty"`
	// Transport selects the media path: "webrtc" (P2P, default) or "relay"
	// (VP8 frames streamed through the broker over this WS — full-Ziti, no STUN).
	Transport string `json:"transport,omitempty"`
}

// zitiServiceForAgent returns the Ziti overlay service the device should dial
// for remote-support signaling, or "" to use the public WSS. Non-empty only
// when REMOTE_SUPPORT_OVER_ZITI is enabled AND this agent has a provisioned Ziti
// identity (so it can actually dial the overlay).
func (h *AgentAPIHandler) zitiServiceForAgent(ctx context.Context, agentID string) string {
	if !remoteSupportOverZitiEnabled() || h.db == nil || h.db.Pool == nil {
		return ""
	}
	var zitiID string
	err := h.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(ziti_identity_id,'') FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgIDFrom(ctx)).Scan(&zitiID)
	if err != nil || zitiID == "" {
		return ""
	}
	return remoteSupportZitiService
}

// remoteSupportPollInterval is the shortened /agent/config poll cadence used
// while a remote-support session is in flight, so the device notices consent
// prompts and (dis)connect transitions within seconds instead of waiting out
// the normal posture reporting interval.
const remoteSupportPollInterval = "5s"

// baselinePollInterval is the /agent/config cadence used when NO remote-support
// session is active. It must stay short enough that a device notices a NEWLY
// created support session on its own — otherwise, after one session ends the
// interval would revert to a long posture cadence and the operator would have
// to restart the agent before a second session could ever connect. 30s trades
// a little extra config traffic for "just works" reconnects.
const baselinePollInterval = "30s"

// defaultAgentConfig returns the built-in fallback configuration used when no
// agent ID is provided or the database is unavailable.
func defaultAgentConfig() agentConfigResponse {
	return agentConfigResponse{
		Checks: []agentCheck{
			{Name: "os_version", Enabled: true, Type: "os_version"},
			{Name: "disk_encryption", Enabled: true, Type: "disk_encryption"},
			{Name: "process_running", Enabled: true, Type: "process_running"},
		},
		ReportInterval:    baselinePollInterval,
		EnforcementPolicy: "monitor",
	}
}

// StartGracePeriodEnforcer runs a background goroutine that periodically
// checks for expired grace periods and escalates to suspended status.
func (h *AgentAPIHandler) StartGracePeriodEnforcer(ctx context.Context, interval time.Duration) {
	ctx = orgctx.WithBypassRLS(ctx)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.enforceExpiredGracePeriods(ctx)
				h.sweepSilentDevices(ctx)
				h.expireAgentCommands(ctx)
				h.expireAgentDiagnostics(ctx)
				h.expireAgenticActions(ctx)
				h.expireAssistSessions(ctx)
				h.expireAssistIntents(ctx)
			}
		}
	}()
	h.logger.Info("Grace period enforcer started", zap.Duration("interval", interval))
}

func (h *AgentAPIHandler) enforceExpiredGracePeriods(ctx context.Context) {
	if h.db == nil || h.db.Pool == nil {
		return
	}

	// Find agents with expired grace periods. This sweep runs once per install
	// over every tenant's fleet (v197 belted the table), so it opts out of RLS
	// explicitly; each row it returns carries its own tenant.
	// Only an active device can lapse: a revoked, retired or suspended row
	// keeps the status it was given.
	//orgscope:ignore install-wide compliance sweep over every tenant's fleet; the RETURNING rows carry their own org_id
	rows, err := h.db.Pool.Query(orgctx.WithBypassRLS(ctx), `
		UPDATE enrolled_agents
		SET status = 'suspended', compliance_status = 'non_compliant'
		WHERE compliance_status = 'grace_period'
		AND status = 'active'
		AND last_report_at < NOW() - INTERVAL '24 hours'
		RETURNING agent_id, ziti_identity_id
	`)
	if err != nil {
		h.logger.Error("Failed to enforce grace periods", zap.Error(err))
		return
	}
	defer rows.Close()

	count := 0
	var lapsed []string
	for rows.Next() {
		var agentID string
		var zitiID *string
		if err := rows.Scan(&agentID, &zitiID); err != nil {
			continue
		}
		h.logger.Warn("Agent suspended: grace period expired",
			zap.String("agent_id", agentID))
		h.logAuditEvent("agent.suspended", agentID, "enforced", "grace period expired")
		h.logAuditEventToDB(ctx, "agent.suspended", agentID, "enforced", "grace period expired")
		count++
		lapsed = append(lapsed, agentID)
	}
	rows.Close()
	// A suspended device is no longer trusted: its identity loses the
	// attribute (the sync reads the compliance the UPDATE just wrote) and
	// whatever it was reaching is cut. Before this the row said suspended
	// and the overlay said nothing.
	if h.zm != nil {
		rctx := orgctx.WithBypassRLS(ctx)
		for _, agentID := range lapsed {
			if err := h.zm.SyncDeviceIdentity(rctx, agentID); err != nil {
				h.logger.Warn("grace expiry: device identity sync failed", zap.String("agent_id", agentID), zap.Error(err))
			}
			h.zm.SeverDeviceCircuits(rctx, agentID)
		}
	}
	if count > 0 {
		h.logger.Info("Grace period enforcement complete", zap.Int("suspended", count))
	}
}

// HandleConfig returns the agent configuration, taking into account the agent's enrollment status when an X-Agent-ID header (or query parameter) is supplied.
//
// Status-based behaviour:
//   - revoked  → 403 Forbidden
//   - suspended → empty check list, long report interval
//   - pending  → minimal config (os_version only, 1 h interval)
//   - active   → full config built from enabled posture_checks rows
//
// defaultConfigWithSupport returns the default agent config but ALSO embeds an
// in-flight remote-support session pointer (with consent fields) if one is
// active for the agent. Used by the config early-return paths (posture-check
// query error, or no enabled checks) so a device without posture checks can
// still learn about a support session and grant/deny attended-support consent.
func (h *AgentAPIHandler) defaultConfigWithSupport(ctx context.Context, agentID string) agentConfigResponse {
	cfg := defaultAgentConfig()
	if info, ok := findActiveSessionForAgent(ctx, h.db, agentID); ok {
		cfg.RemoteSupport = &agentRemoteSupportInfo{
			SessionID:       info.SessionID,
			Mode:            info.Mode,
			WSPath:          "/api/v1/access/agent/remote-support/sessions/" + info.SessionID + "/ws",
			ICEServers:      info.ICEServers,
			Recording:       info.Recording,
			ConsentRequired: info.ConsentRequired,
			ConsentStatus:   info.ConsentStatus,
			ConsentPath:     "/api/v1/access/agent/remote-support/sessions/" + info.SessionID + "/consent",
			ZitiService:     h.zitiServiceForAgent(ctx, agentID),
			Transport:       info.Transport,
		}
		// Fast-poll while a support session is in flight (see HandleConfig).
		cfg.ReportInterval = remoteSupportPollInterval
	}
	return cfg
}

// Falls back to defaultAgentConfig when no agent ID is given or the DB is nil.
func (h *AgentAPIHandler) HandleConfig(c *gin.Context) {
	// 1. Authenticate. The agent id used to come from a header OR an `agent_id`
	//    query parameter, unverified, so anyone who could reach the service
	//    could read any enrolled device's check list, report cadence, kiosk
	//    policy and Windows-app discovery job by guessing an id.
	agentID, ok := h.requireEnrolledAgent(c)
	if !ok {
		return
	}

	if !h.requireSignatureOnceShown(c, agentID, nil) {
		return
	}

	// 2. Fall back to defaults when the DB is unavailable. (An unauthenticated
	//    caller no longer reaches this: it is answered 401 above. An agent's own
	//    client treats any error as "use defaults", so nothing breaks for one.)
	if h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusOK, defaultAgentConfig())
		return
	}

	ctx := c.Request.Context()

	// 3. Query enrolled_agents for the agent's current status AND platform so
	//    we can filter posture_checks to the rows applicable to this client.
	var status string
	var platform *string
	var deviceTrusted *bool
	var agentTags []string
	err := h.db.Pool.QueryRow(ctx, `
		SELECT ea.status, ea.platform, kd.trusted, COALESCE(ea.tags, '{}')
		  FROM enrolled_agents ea
		  LEFT JOIN known_devices kd ON kd.id = ea.known_device_id
		 WHERE ea.agent_id = $1 AND ea.org_id = $2`, agentID, orgIDFrom(ctx),
	).Scan(&status, &platform, &deviceTrusted, &agentTags)
	if err != nil {
		// Agent not found or DB error — return defaults.
		h.logger.Warn("HandleConfig: could not fetch agent status",
			logsafe.String("agent_id", agentID), zap.Error(err))
		c.JSON(http.StatusOK, defaultAgentConfig())
		return
	}
	agentPlatform := ""
	if platform != nil {
		agentPlatform = *platform
	}
	// A device with no linked known_devices row (token-enrolled or legacy) is
	// not trusted rather than unknown: the overlay reads the same absence the
	// same way.
	trusted := deviceTrusted != nil && *deviceTrusted

	// 4. Build response based on status.
	switch status {
	case "revoked":
		// requireEnrolledAgent already refuses a revoked agent, so this branch
		// is reached only when the revoke lands between that read and this one.
		h.logAuditEvent("agent.config_denied", agentID, "denied", "agent revoked")
		h.logAuditEventToDB(ctx, "agent.config_denied", agentID, "denied", "agent revoked")
		c.JSON(http.StatusForbidden, gin.H{"error": "agent has been revoked"})
		return

	case "suspended":
		cfg := agentConfigResponse{
			Checks:            []agentCheck{},
			ReportInterval:    "24h",
			EnforcementPolicy: "block",
			EnrollmentStatus:  status,
			DeviceTrusted:     trusted,
		}
		c.JSON(http.StatusOK, cfg)
		return

	case "pending":
		cfg := agentConfigResponse{
			Checks: []agentCheck{
				{Name: "os_version", Enabled: true, CheckType: "os_version", Type: "os_version", Severity: "low"},
			},
			ReportInterval:    "1h",
			EnforcementPolicy: "monitor",
			EnrollmentStatus:  status,
			DeviceTrusted:     trusted,
		}
		c.JSON(http.StatusOK, cfg)
		return

	case "active":
		// The default list, when there is none of the organization's own to
		// send. The device is still told what it is.
		fallback := func() agentConfigResponse {
			cfg := h.defaultConfigWithSupport(ctx, agentID)
			cfg.EnrollmentStatus, cfg.DeviceTrusted = status, trusted
			return cfg
		}

		// 5. Query enabled posture checks ordered by severity, filtered to the
		//    agent's platform when one was recorded at enrollment. platforms
		//    is a JSONB array (see migration 202605150002); the ? operator
		//    tests array membership. When platform is unset (legacy Go agents
		//    enrolled before 202605150001), fall back to returning every
		//    enabled check.
		//    tags (v255) target the same way: NULL or empty reaches every
		//    device, otherwise only one carrying at least one of the tags.
		query := `SELECT check_type, parameters, severity
		            FROM posture_checks
		           WHERE enabled = true
		             AND (tags IS NULL OR jsonb_array_length(tags) = 0 OR tags ?| $1::text[])
		           ORDER BY severity`
		args := []interface{}{agentTags}
		if agentPlatform != "" {
			query = `SELECT check_type, parameters, severity
			           FROM posture_checks
			          WHERE enabled = true
			            AND (platforms IS NULL OR platforms ? $2 OR platforms ? 'any')
			            AND (tags IS NULL OR jsonb_array_length(tags) = 0 OR tags ?| $1::text[])
			          ORDER BY severity`
			args = []interface{}{agentTags, agentPlatform}
		}
		rows, queryErr := h.db.Pool.Query(ctx, query, args...)
		if queryErr != nil {
			h.logger.Warn("HandleConfig: could not query posture_checks",
				logsafe.String("agent_id", agentID), zap.Error(queryErr))
			h.writeActiveAgentConfig(c, agentID, fallback())
			return
		}
		defer rows.Close()

		var checks []agentCheck
		for rows.Next() {
			var checkType, severity string
			var parametersJSON []byte
			if scanErr := rows.Scan(&checkType, &parametersJSON, &severity); scanErr != nil {
				h.logger.Warn("HandleConfig: failed to scan posture_check row", zap.Error(scanErr))
				continue
			}
			// The table also holds the Ziti posture checks the controller
			// enforces (OS, Domain, MFA, ...). No agent can run one: the Go
			// agent answered each with "unknown check type" and the Android
			// agent dropped it. Only the agents' own vocabulary is served.
			if posturevocab.KindOf(checkType) != posturevocab.KindAgent {
				continue
			}
			checks = append(checks, agentCheck{
				Name:      checkType,
				Enabled:   true,
				CheckType: checkType,
				Type:      checkType,
				Severity:  severity,
				Params:    agentCheckParams(parametersJSON),
			})
		}
		if rows.Err() != nil {
			h.logger.Warn("HandleConfig: rows iteration error", zap.Error(rows.Err()))
		}

		// Fall back to a defaults-shaped config when no enabled checks exist —
		// but STILL embed an in-flight remote-support session pointer if one is
		// active, otherwise a device with no posture checks could never learn it
		// has a support session (and, for attended support, could never grant
		// consent). checks stays empty; the rest of the config is the default.
		if len(checks) == 0 {
			h.writeActiveAgentConfig(c, agentID, fallback())
			return
		}

		cfg := agentConfigResponse{
			Checks:            checks,
			ReportInterval:    baselinePollInterval,
			EnforcementPolicy: "enforce",
			EnrollmentStatus:  status,
			DeviceTrusted:     trusted,
		}

		// Embed the effective kiosk policy (Phase 3). Errors during
		// resolution are non-fatal — they don't break the rest of config
		// delivery, just leave the kiosk_policy field unset.
		if kp, kpErr := resolveEffectiveKioskPolicy(ctx, h.db, agentID); kpErr == nil && kp != nil {
			cfg.KioskPolicy = kp
		} else if kpErr != nil {
			h.logger.Warn("HandleConfig: kiosk policy resolution failed",
				logsafe.String("agent_id", agentID), zap.Error(kpErr))
		}

		// Phase 4: embed an in-flight remote-support session pointer if one
		// exists for this agent so the device knows where to dial signaling.
		if info, ok := findActiveSessionForAgent(ctx, h.db, agentID); ok {
			cfg.RemoteSupport = &agentRemoteSupportInfo{
				SessionID:       info.SessionID,
				Mode:            info.Mode,
				WSPath:          "/api/v1/access/agent/remote-support/sessions/" + info.SessionID + "/ws",
				ICEServers:      info.ICEServers,
				Recording:       info.Recording,
				ConsentRequired: info.ConsentRequired,
				ConsentStatus:   info.ConsentStatus,
				ConsentPath:     "/api/v1/access/agent/remote-support/sessions/" + info.SessionID + "/consent",
				ZitiService:     h.zitiServiceForAgent(ctx, agentID),
				Transport:       info.Transport,
			}
			// Fast-poll while a support session is in flight so the device
			// picks up the (dis)connect + consent transitions in seconds
			// instead of waiting out the normal posture interval.
			cfg.ReportInterval = remoteSupportPollInterval
		}

		// Windows-app discovery job — present only for an agent bound to a
		// windows_app_host, telling it to -Report and POST the catalog JSON back.
		cfg.WindowsAppDiscovery = h.windowsAppDiscoveryForAgent(ctx, agentID)

		h.writeActiveAgentConfig(c, agentID, cfg)
		return

	default:
		// Unknown status — return defaults.
		c.JSON(http.StatusOK, defaultAgentConfig())
	}
}

// agentRecord holds the fields returned by HandleListAgents.
type agentRecord struct {
	AgentID     string `json:"agent_id"`
	DeviceID    string `json:"device_id"`
	Hostname    string `json:"hostname"`
	Platform    string `json:"platform"`
	Status      string `json:"status"`
	Quarantined bool   `json:"quarantined"` // suspended by an administrator
	// AwaitingReenrolment: reinstated after a revoke, not enrolled again yet.
	AwaitingReenrolment bool       `json:"awaiting_reenrolment"`
	ComplianceStatus    string     `json:"compliance_status"`
	ComplianceScore     float64    `json:"compliance_score"`
	LastSeenAt          *time.Time `json:"last_seen_at"`
	EnrolledAt          *time.Time `json:"enrolled_at"`
	// TunnelStatus is the tunneler state the agent last reported (nil when it
	// never reported one); TunnelLastSeen is when it last reported it up.
	TunnelStatus   *agentTunnelStatus `json:"tunnel_status"`
	TunnelLastSeen *time.Time         `json:"tunnel_last_seen"`
	// TunnelPolicyVersion is the tunnel policy version the device last
	// reported applying, TunnelPolicyAppliedAt when that changed, and
	// TunnelPolicyState "applied" when it is the organization's current
	// version ("applied_with_gaps" when the device cannot enforce part of
	// it), "pending" when it is not, "" when the device reports no tunnel
	// status (tunnel_policy.go).
	TunnelPolicyVersion   *string    `json:"tunnel_policy_version"`
	TunnelPolicyAppliedAt *time.Time `json:"tunnel_policy_applied_at"`
	TunnelPolicyState     string     `json:"tunnel_policy_state"`
	// LastReportAt is the agent's last report; Live says whether that falls
	// within AGENT_LIVENESS_TIMEOUT, so the device can count as trusted. Live
	// is absent when the rule is off.
	LastReportAt *time.Time `json:"last_report_at"`
	Live         *bool      `json:"live,omitempty"`
	// OwnerUserID and OwnerUsername name the person the device belongs to:
	// the one who enrolled it from their own session, or claimed it by
	// enrolling it again. Both are empty for a device enrolled with a fleet
	// token and never claimed ("unclaimed" in the console).
	OwnerUserID   string `json:"owner_user_id"`
	OwnerUsername string `json:"owner_username"`
	// CredentialRefused is true while the device's last requests were refused
	// 401 (its token no longer matches the row) and none has been accepted
	// since; CredentialRefusedAt is the latest refusal. Such a device is not
	// offline: it is reaching the server and being turned away, and enrolling
	// it again fixes it.
	CredentialRefused   bool       `json:"credential_refused"`
	CredentialRefusedAt *time.Time `json:"credential_refused_at"`
	// AgentVersion is the build the device last reported; UpdateState its
	// last update outcome (v253).
	AgentVersion string          `json:"agent_version"`
	UpdateState  json.RawMessage `json:"update_state,omitempty"`
	// Tags are the device's labels (v250); they target posture checks (v255).
	Tags []string `json:"tags"`
	// TPM is the device key attestation, observed only (agent_tpm.go).
	TPM tpmView `json:"tpm_attestation"`
}

// HandleListAgents returns a JSON array of all enrolled agents (operator tier).
// When the database is unavailable it returns an empty array.
func (h *AgentAPIHandler) HandleListAgents(c *gin.Context) {
	if h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusOK, []agentRecord{})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	// This organization's fleet, not the installation's (v197). The owner is
	// joined within the same tenant: a user row of another organization is
	// never named here, whatever an enrolment once wrote.
	rows, err := h.db.Pool.Query(ctx, `
		SELECT ea.agent_id, ea.device_id,
		       COALESCE(NULLIF(ea.hostname,''), ea.metadata->>'hostname',''), COALESCE(ea.platform, ea.metadata->>'platform',''),
		       ea.status, ea.compliance_status, ea.compliance_score, ea.last_seen_at, ea.enrolled_at,
		       ea.tunnel_status, ea.tunnel_last_seen, ea.tunnel_policy_version, ea.tunnel_policy_applied_at,
		       ea.last_report_at,
		       COALESCE(u.id::text, ''), COALESCE(u.username, ''),
		       ea.auth_fail_count, ea.auth_failed_at,
		       COALESCE(ea.agent_version, ''), ea.update_state, COALESCE(ea.tags, '{}'),
		       ea.quarantined_at IS NOT NULL,
		       ea.status = 'pending' AND ea.reinstated_at IS NOT NULL, ea.tpm_attestation
		FROM enrolled_agents ea
		LEFT JOIN users u ON u.id = ea.enrolled_by_user_id AND u.org_id = ea.org_id
		WHERE ea.org_id = $1 AND ($2 OR ea.status <> 'retired')
		  AND ($3 = '' OR ea.agent_version = $3)
		  AND ($4 = '' OR ea.tags @> ARRAY[$4]::text[])
		ORDER BY ea.last_seen_at DESC NULLS LAST, ea.enrolled_at DESC
	`, org.ID, c.Query("include_retired") == "1", strings.TrimSpace(c.Query("version")),
		strings.ToLower(strings.TrimSpace(c.Query("tag"))))
	if err != nil {
		h.logger.Error("HandleListAgents: failed to query enrolled_agents", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list agents"})
		return
	}
	defer rows.Close()

	// The current policy version, to say which devices run it. Unknown when
	// it cannot be read: every device's state is then "".
	var orgTunnel *orgTunnelPolicy
	if h.db != nil && h.db.Pool != nil {
		if o, err := loadOrgTunnelPolicy(ctx, h.db, orgIDFrom(ctx)); err == nil {
			orgTunnel = o
		}
	}

	var timeout time.Duration
	if cfg := h.cfg(); cfg != nil {
		timeout = cfg.AgentLiveness()
	}
	now := time.Now()

	// The TPM roots trusted now; a list that cannot read them verifies nothing.
	bundle, rootsErr := h.ekRootsBundle(ctx, org.ID)
	var roots ekRoots
	if rootsErr == nil {
		roots, rootsErr = parseEKRoots(bundle)
	}
	if rootsErr != nil {
		h.logger.Warn("HandleListAgents: the TPM roots cannot be read", zap.Error(rootsErr))
	}

	agents := []agentRecord{}
	for rows.Next() {
		var rec agentRecord
		var tunnelRaw []byte
		var authFailCount int
		var updateRaw, tpmRaw []byte
		if scanErr := rows.Scan(
			&rec.AgentID,
			&rec.DeviceID,
			&rec.Hostname,
			&rec.Platform,
			&rec.Status,
			&rec.ComplianceStatus,
			&rec.ComplianceScore,
			&rec.LastSeenAt,
			&rec.EnrolledAt,
			&tunnelRaw,
			&rec.TunnelLastSeen,
			&rec.TunnelPolicyVersion,
			&rec.TunnelPolicyAppliedAt,
			&rec.LastReportAt,
			&rec.OwnerUserID,
			&rec.OwnerUsername,
			&authFailCount,
			&rec.CredentialRefusedAt,
			&rec.AgentVersion,
			&updateRaw,
			&rec.Tags,
			&rec.Quarantined,
			&rec.AwaitingReenrolment,
			&tpmRaw,
		); scanErr != nil {
			h.logger.Warn("HandleListAgents: failed to scan row", zap.Error(scanErr))
			continue
		}
		if len(tunnelRaw) > 0 {
			var ts agentTunnelStatus
			if json.Unmarshal(tunnelRaw, &ts) == nil {
				rec.TunnelStatus = &ts
			}
		}
		if len(updateRaw) > 0 {
			rec.UpdateState = json.RawMessage(updateRaw)
		}
		rec.TPM = viewTPMEvidence(tpmRaw, roots, rootsErr)
		current := ""
		if orgTunnel != nil {
			current = orgTunnel.forDevice(rec.Tags).Version
		}
		rec.TunnelPolicyState = tunnelPolicyState(rec.TunnelPolicyVersion, rec.TunnelStatus, current)
		rec.CredentialRefused = credentialRefused(authFailCount, rec.Status)
		if timeout > 0 {
			live := rec.LastReportAt != nil && now.Sub(*rec.LastReportAt) <= timeout
			rec.Live = &live
		}
		agents = append(agents, rec)
	}
	if rows.Err() != nil {
		h.logger.Warn("HandleListAgents: rows iteration error", zap.Error(rows.Err()))
	}

	c.JSON(http.StatusOK, agents)
}

// agentPostureRow is one latest posture result for an agent, for the console.
type agentPostureRow struct {
	CheckType         string    `json:"check_type"`
	Status            string    `json:"status"`
	Score             float64   `json:"score"`
	Severity          string    `json:"severity"`
	Message           string    `json:"message"`
	Enforced          bool      `json:"enforced"`
	EnforcementAction string    `json:"enforcement_action"`
	ReportedAt        time.Time `json:"reported_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// agentPostureResponse is the payload for GET /agents/:agent_id/posture: the
// latest result per check_type plus the derived Ziti tier so an admin can see
// exactly why a device is (or isn't) device-trusted.
type agentPostureResponse struct {
	AgentID       string            `json:"agent_id"`
	Compliant     bool              `json:"compliant"`
	DeviceTrusted bool              `json:"device_trusted"`
	Tier          string            `json:"tier"` // "tier1" | "tier2"
	Results       []agentPostureRow `json:"results"`
}

// HandleAgentPosture returns an agent's latest posture result per check plus its
// current Ziti tier (device-trusted or not). Operator tier. Read-only.
func (h *AgentAPIHandler) HandleAgentPosture(c *gin.Context) {
	agentID := c.Param("agent_id")
	if agentID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id is required"})
		return
	}
	resp := agentPostureResponse{AgentID: agentID, Results: []agentPostureRow{}, Tier: "tier1"}
	if h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusOK, resp)
		return
	}
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Latest row per check_type (DISTINCT ON, newest first), this tenant's.
	rows, err := h.db.Pool.Query(ctx, `
		SELECT DISTINCT ON (check_type)
		       check_type, status, score, severity, COALESCE(message,''),
		       enforced, COALESCE(enforcement_action,''), reported_at, expires_at
		  FROM agent_posture_results
		 WHERE agent_id = $1 AND org_id = $2
		 ORDER BY check_type, reported_at DESC`, agentID, org.ID)
	if err != nil {
		h.logger.Warn("HandleAgentPosture: query failed", zap.String("agent_id", logsafe.Clean(agentID)), zap.Error(err))
		c.JSON(http.StatusOK, resp)
		return
	}
	defer rows.Close()

	compliant := true
	for rows.Next() {
		var r agentPostureRow
		if err := rows.Scan(&r.CheckType, &r.Status, &r.Score, &r.Severity, &r.Message,
			&r.Enforced, &r.EnforcementAction, &r.ReportedAt, &r.ExpiresAt); err != nil {
			continue
		}
		// A critical/high failure makes the device non-compliant (mirrors the
		// enforcement logic in HandleReport).
		if r.Status == "fail" && (r.Severity == "critical" || r.Severity == "high") {
			compliant = false
		}
		resp.Results = append(resp.Results, r)
	}
	resp.Compliant = compliant

	// Reflect the actual Ziti tier: is device-trusted currently on the identity?
	if h.zm != nil {
		rctx := orgctx.WithBypassRLS(ctx)
		var zitiID string
		if err := h.db.Pool.QueryRow(rctx, `
			SELECT zi.ziti_id FROM ziti_identities zi
			JOIN enrolled_agents ea ON ea.enrolled_by_user_id = zi.user_id AND ea.org_id = zi.org_id
			WHERE ea.agent_id = $1 AND ea.org_id = $2 LIMIT 1`, agentID, org.ID).Scan(&zitiID); err == nil && zitiID != "" {
			if attrs, aerr := h.zm.GetIdentityRoleAttributes(rctx, zitiID); aerr == nil {
				for _, a := range attrs {
					if a == "device-trusted" {
						resp.DeviceTrusted = true
						resp.Tier = "tier2"
						break
					}
				}
			}
		}
	}

	c.JSON(http.StatusOK, resp)
}

// HandleRevokeAgent sets an agent's status to 'revoked' and optionally removes
// its Ziti identity.
func (h *AgentAPIHandler) HandleRevokeAgent(c *gin.Context) {
	agentID := c.Param("agent_id")
	if agentID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id is required"})
		return
	}
	if c.Query("purge") == "1" {
		h.purgeRetiredAgent(c, agentID)
		return
	}

	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		org, err := orgctx.From(ctx)
		if err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
			return
		}

		// Fetch the Ziti identity ID before revoking so we can remove it.
		var zitiIdentityID, knownDeviceID string
		lookupErr := h.db.Pool.QueryRow(ctx,
			`SELECT COALESCE(ziti_identity_id, ''), COALESCE(known_device_id::text, '') FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`,
			agentID, org.ID,
		).Scan(&zitiIdentityID, &knownDeviceID)

		// The full revoke: sessions terminated, identity deleted, the known
		// device untrusted and the device's tokens revoked. It used to stop
		// at the status and the identity, so the device's refresh tokens
		// kept minting and its browser trust stayed.
		if h.revokeDevice != nil {
			if errors.Is(lookupErr, pgx.ErrNoRows) {
				c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
				return
			}
			if lookupErr != nil {
				h.logger.Error("HandleRevokeAgent: failed to read agent", logsafe.String("agent_id", agentID), zap.Error(lookupErr))
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke agent"})
				return
			}
			if h.agentIsRetired(ctx, agentID, org.ID) {
				c.JSON(http.StatusConflict, gin.H{"error": "the device is retired; there is nothing to revoke"})
				return
			}
			res := h.revokeDevice(ctx, org.ID, agentID, zitiIdentityID, knownDeviceID)
			outcome, detail := "success", "admin action"
			if len(res.Warnings) > 0 {
				outcome, detail = "partial", "admin action; not done: "+strings.Join(res.Warnings, "; ")
			}
			if !res.AgentRevoked {
				outcome = "failure"
			}
			h.logAuditEvent("agent.revoked", agentID, outcome, detail)
			h.logAuditEventToDB(ctx, "agent.revoked", agentID, outcome, detail)
			if !res.AgentRevoked {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke agent", "agent_id": agentID, "result": res})
				return
			}
			h.logger.Info("Agent revoked", logsafe.String("agent_id", agentID), zap.Int("warnings", len(res.Warnings)))
			c.JSON(http.StatusOK, gin.H{"status": "revoked", "agent_id": agentID, "result": res})
			return
		}

		tag, err := h.db.Pool.Exec(ctx,
			`UPDATE enrolled_agents SET status = 'revoked', compliance_status = 'unknown'
			  WHERE agent_id = $1 AND org_id = $2 AND status <> 'retired'`,
			agentID, org.ID,
		)
		if err != nil {
			h.logger.Error("HandleRevokeAgent: failed to update status",
				logsafe.String("agent_id", agentID), zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke agent"})
			return
		}
		// Another tenant's device is not found, not revoked (v197).
		if tag.RowsAffected() == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "agent not found"})
			return
		}

		// Remove Ziti identity if available.
		if h.zm != nil && zitiIdentityID != "" {
			if delErr := h.zm.DeleteIdentity(ctx, zitiIdentityID); delErr != nil {
				h.logger.Warn("HandleRevokeAgent: failed to delete Ziti identity",
					logsafe.String("agent_id", agentID),
					zap.String("ziti_identity_id", zitiIdentityID),
					zap.Error(delErr))
			}
		}
	} else if h.zm != nil {
		// No DB but ZitiManager present — best-effort removal using agentID as identity name.
		if delErr := h.zm.DeleteIdentity(context.Background(), agentID); delErr != nil {
			h.logger.Warn("HandleRevokeAgent: failed to delete Ziti identity (no db)",
				logsafe.String("agent_id", agentID), zap.Error(delErr))
		}
	}

	h.logger.Info("Agent revoked", logsafe.String("agent_id", agentID))
	h.logAuditEvent("agent.revoked", agentID, "success", "admin action")
	h.logAuditEventToDB(c.Request.Context(), "agent.revoked", agentID, "success", "admin action")
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "agent_id": agentID})
}

// HandleApproveAgent transitions an agent from 'pending' to 'active' and
// optionally creates a Ziti identity, returning a ziti_jwt if available.
func (h *AgentAPIHandler) HandleApproveAgent(c *gin.Context) {
	agentID := c.Param("agent_id")
	if agentID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "agent_id is required"})
		return
	}

	response := gin.H{"status": "active", "agent_id": agentID}

	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		org, err := orgctx.From(ctx)
		if err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
			return
		}
		tag, err := h.db.Pool.Exec(ctx,
			`UPDATE enrolled_agents SET status = 'active' WHERE agent_id = $1 AND org_id = $2 AND status = 'pending' AND reinstated_at IS NULL`,
			agentID, org.ID,
		)
		if err != nil {
			h.logger.Error("HandleApproveAgent: failed to update status",
				logsafe.String("agent_id", agentID), zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to approve agent"})
			return
		}

		// If no rows were updated the agent either doesn't exist or is not pending.
		if tag.RowsAffected() == 0 {
			c.JSON(http.StatusConflict, gin.H{"error": "agent not found or not awaiting approval (a reinstated device becomes active when it enrols again)"})
			return
		}

		// Create Ziti identity for the newly approved agent.
		if h.zm != nil {
			approvedAttrs, aerr := h.zm.DeviceAttributes(ctx, agentID)
			if aerr != nil {
				approvedAttrs = deviceAttributesFrom(agentID, "", nil, false)
			}
			zitiID, zitiJWT, zitiErr := h.zm.CreateIdentity(ctx, deviceIdentityName(agentID), "Device", approvedAttrs)
			if zitiErr != nil {
				h.logger.Warn("HandleApproveAgent: failed to create Ziti identity",
					logsafe.String("agent_id", agentID), zap.Error(zitiErr))
			} else if _, linkErr := h.db.Pool.Exec(ctx,
				`UPDATE enrolled_agents SET ziti_identity_id = $1 WHERE agent_id = $2 AND org_id = $3`,
				zitiID, agentID, org.ID); linkErr != nil {
				// Approving is what puts this device on the network. The
				// identity is live; the row that says which agent owns it is
				// not, so removing the agent will not remove its access.
				h.logger.Error("approved an agent and could not link its new Ziti identity to the agent row",
					logsafe.String("agent_id", agentID), zap.String("ziti_id", zitiID), zap.Error(linkErr))
				response["warning"] = "The agent was approved and its network identity created, but the two " +
					"could not be linked. Re-run the agent's enrolment, or remove the identity by hand."
			} else {
				response["ziti_jwt"] = zitiJWT
			}
		}
	}

	h.logger.Info("Agent approved", logsafe.String("agent_id", agentID))
	h.logAuditEvent("agent.approved", agentID, "success", "admin action")
	h.logAuditEventToDB(c.Request.Context(), "agent.approved", agentID, "success", "admin action")
	c.JSON(http.StatusOK, response)
}

// enrollmentTokenRecord is the response shape for list-tokens.
type enrollmentTokenRecord struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at"`
	Revoked     bool       `json:"revoked"`
	Reusable    bool       `json:"reusable"`
	MaxUses     *int       `json:"max_uses"`
	Uses        int        `json:"uses"`
	DefaultTags []string   `json:"default_tags"`
	LastUsedAt  *time.Time `json:"last_used_at"`
}

// generateTokenRequest is the optional body for HandleGenerateToken.
type generateTokenRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Reusable mints a fleet/MDM bootstrap token: multi-use (up to MaxUses,
	// or without a cap) and long-lived. Use for GPO/Intune silent rollout.
	Reusable bool `json:"reusable"`
	// TTLHours overrides the lifetime: at most a year (8760h). Defaults are
	// 24h for a single-use token and 90 days for a fleet token.
	TTLHours int `json:"ttl_hours"`
	// MaxUses caps how many devices a fleet token enrols. 0 = no cap.
	MaxUses int `json:"max_uses"`
	// DefaultTags are stamped on every device the token enrols.
	DefaultTags []string `json:"default_tags"`
}

const (
	maxEnrollmentTokenTTLHours   = 8760 // one year; v250 checks <= 366 days
	defaultFleetTokenTTL         = 90 * 24 * time.Hour
	defaultSingleUseTokenTTL     = 24 * time.Hour
	maxEnrollmentTokenTags       = 32
	maxEnrollmentTokenTagLength  = 64
	maxEnrollmentTokenNameLength = 255
)

// normalizeTokenTags trims, lowercases, de-duplicates and bounds tags.
func normalizeTokenTags(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		if len(t) > maxEnrollmentTokenTagLength {
			return nil, fmt.Errorf("tag %q is longer than %d characters", t, maxEnrollmentTokenTagLength)
		}
		seen[t] = true
		out = append(out, t)
	}
	if len(out) > maxEnrollmentTokenTags {
		return nil, fmt.Errorf("at most %d tags", maxEnrollmentTokenTags)
	}
	return out, nil
}

// HandleGenerateToken creates a new enrollment token, stores its SHA-256 hash,
// and returns the plaintext token to the caller exactly once.
//
// A fleet (reusable) token is exempt from the hourly enrolment quota: the
// quota caps a credential minting one-time tokens in a loop, and a fleet
// token is one row that admits many devices -- it is bounded by its own
// max_uses and its year-at-most lifetime instead, and minting it carries the
// fresh-MFA gate (RegisterAgentAdminRoutes).
//
// created_by is the signed-in caller. A created_by in the body is ignored: it
// let whoever minted a token record somebody else as its author.
func (h *AgentAPIHandler) HandleGenerateToken(c *gin.Context) {
	var req generateTokenRequest
	// Ignore parse errors — all fields are optional.
	_ = c.ShouldBindJSON(&req)

	if req.TTLHours < 0 || req.TTLHours > maxEnrollmentTokenTTLHours {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("ttl_hours must be between 1 and %d (one year)", maxEnrollmentTokenTTLHours)})
		return
	}
	if req.MaxUses < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "max_uses must not be negative"})
		return
	}
	if !req.Reusable && (req.MaxUses > 0 || len(req.DefaultTags) > 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "max_uses and default_tags apply to reusable (fleet) tokens only"})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if len(req.Name) > maxEnrollmentTokenNameLength {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is too long"})
		return
	}
	tags, err := normalizeTokenTags(req.DefaultTags)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	plaintext := uuid.New().String()
	hash := sha256Hex(plaintext)
	ttl := defaultSingleUseTokenTTL
	if req.Reusable {
		ttl = defaultFleetTokenTTL
	}
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	expiresAt := time.Now().UTC().Add(ttl)
	var maxUsesArg interface{}
	if req.MaxUses > 0 {
		maxUsesArg = req.MaxUses
	}

	var tokenID string

	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		// The token is minted in the caller's tenant, and the device it admits
		// enrols into that tenant (v197).
		org, err := orgctx.From(ctx)
		if err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
			return
		}
		if !enrollmentQuotaExempt(req.Reusable) && h.refuseIfEnrollmentQuotaExceeded(c, org.ID) {
			return
		}
		err = h.db.Pool.QueryRow(ctx, `
			INSERT INTO agent_enrollment_tokens (token_hash, name, description, created_by, expires_at, reusable, max_uses, default_tags, org_id)
			VALUES ($1, NULLIF($2,''), $3, $4, $5, $6, $7, $8, $9)
			RETURNING id
		`, hash, req.Name, req.Description, c.GetString("user_id"), expiresAt, req.Reusable, maxUsesArg, tags, org.ID).Scan(&tokenID)
		if err != nil {
			h.logger.Error("HandleGenerateToken: failed to insert token", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
			return
		}
	} else {
		// Dev mode — generate a local ID without DB persistence.
		tokenID = uuid.New().String()
	}

	kind := "single_use"
	if req.Reusable {
		kind = "fleet"
	}
	h.logger.Info("Enrollment token generated", zap.String("token_id", tokenID), zap.String("kind", kind))
	h.logAuditEvent("token.generated", tokenID, "success", kind)
	h.logAuditEventToDB(c.Request.Context(), "token.generated", tokenID, "success", kind)

	resp := gin.H{
		"token":        plaintext,
		"id":           tokenID,
		"name":         req.Name,
		"reusable":     req.Reusable,
		"default_tags": tags,
		"expires_at":   expiresAt.Format(time.RFC3339),
	}
	if req.MaxUses > 0 {
		resp["max_uses"] = req.MaxUses
	} else {
		resp["max_uses"] = nil
	}
	c.JSON(http.StatusOK, resp)
}

// androidAPKPath is the on-disk location served by HandleAPKDownload and
// hashed by HandleAPKInfo. Resolved at request time so the file can be
// replaced without restarting the access service.
const androidAPKPath = "deployments/android/openidx-agent.apk"

// generateQRRequest is the body accepted by HandleGenerateQR. ServerURL must
// be the externally-reachable OpenIDX base URL the device will use during
// Android Enterprise provisioning to download the APK and POST /agent/enroll.
type generateQRRequest struct {
	Description  string `json:"description"`
	TTLMinutes   int    `json:"ttl_minutes"`
	ServerURL    string `json:"server_url"`
	PackageName  string `json:"package_name"`
	ReceiverName string `json:"receiver_name"`
}

// HandleGenerateQR creates a one-shot enrollment token and assembles the
// Android Enterprise QR provisioning payload that bundles it. The plaintext
// token is returned alongside the payload so admins can also distribute it
// out-of-band (link, email).
//
// The payload format follows the Android Enterprise spec
// (PROVISIONING_DEVICE_ADMIN_*) so that scanning the QR during factory-reset
// setup installs our APK and triggers OpenIDXDeviceAdminReceiver with the
// extras bundle that drives auto-enrollment.
func (h *AgentAPIHandler) HandleGenerateQR(c *gin.Context) {
	var req generateQRRequest
	_ = c.ShouldBindJSON(&req)

	if req.TTLMinutes <= 0 {
		req.TTLMinutes = 60 // 1h default — long enough to scan and provision.
	}
	if req.ServerURL == "" {
		req.ServerURL = "https://" + c.Request.Host
	}
	if req.PackageName == "" {
		req.PackageName = "com.openidx.agent"
	}
	if req.ReceiverName == "" {
		req.ReceiverName = req.PackageName + "/.admin.OpenIDXDeviceAdminReceiver"
	}

	plaintext := uuid.New().String()
	hash := sha256Hex(plaintext)
	expiresAt := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute)
	description := req.Description
	if description == "" {
		description = "Android enrollment QR"
	}

	var tokenID string
	createdBy := ""
	if v, ok := c.Get("user_id"); ok {
		if s, _ := v.(string); s != "" {
			createdBy = s
		}
	}

	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		org, err := orgctx.From(ctx)
		if err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
			return
		}
		if h.refuseIfEnrollmentQuotaExceeded(c, org.ID) {
			return
		}
		err = h.db.Pool.QueryRow(ctx, `
			INSERT INTO agent_enrollment_tokens (token_hash, description, created_by, expires_at, org_id)
			VALUES ($1,$2,$3,$4,$5)
			RETURNING id
		`, hash, description, createdBy, expiresAt, org.ID).Scan(&tokenID)
		if err != nil {
			h.logger.Error("HandleGenerateQR: failed to insert token", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate QR token"})
			return
		}
	} else {
		tokenID = uuid.New().String()
	}

	// Look up the APK SHA-256 so the payload's signature-checksum field is
	// honest. Android refuses to provision if the downloaded APK doesn't match.
	apkURL := strings.TrimRight(req.ServerURL, "/") + "/downloads/openidx-agent.apk"
	apkChecksum := ""
	if sum, err := computeAPKSHA256URLSafe(androidAPKPath); err == nil {
		apkChecksum = sum
	}

	payload := map[string]interface{}{
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME":            req.ReceiverName,
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": apkURL,
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM":        apkChecksum,
		"android.app.extra.PROVISIONING_SKIP_ENCRYPTION":                        false,
		"android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED":          true,
		"android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": map[string]string{
			"openidx_server_url":       req.ServerURL,
			"openidx_enrollment_token": plaintext,
		},
	}
	payloadBytes, _ := json.Marshal(payload)

	h.logAuditEvent("token.qr_generated", tokenID, "success", description)
	h.logAuditEventToDB(c.Request.Context(), "token.qr_generated", tokenID, "success", description)

	c.JSON(http.StatusOK, gin.H{
		"id":              tokenID,
		"token":           plaintext,
		"expires_at":      expiresAt.Format(time.RFC3339),
		"server_url":      req.ServerURL,
		"apk_url":         apkURL,
		"apk_checksum":    apkChecksum,
		"qr_payload":      payload,
		"qr_payload_json": string(payloadBytes),
	})
}

// HandleAPKInfo reports the version + checksum of the currently-hosted Android
// agent APK so external installers (CI publishing, MDM relays) can verify
// they have the latest build.
func (h *AgentAPIHandler) HandleAPKInfo(c *gin.Context) {
	checksum, err := computeAPKSHA256URLSafe(androidAPKPath)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "APK not yet published",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"package": "com.openidx.agent",
		"sha256":  checksum,
		"url":     "/downloads/openidx-agent.apk",
	})
}

// HandleAPKDownload serves the hosted Android agent APK. Mounted publicly so
// Android Enterprise provisioning can fetch it during factory-reset setup,
// before any auth context exists.
func (h *AgentAPIHandler) HandleAPKDownload(c *gin.Context) {
	c.Header("Content-Type", "application/vnd.android.package-archive")
	c.Header("Cache-Control", "public, max-age=60")
	c.File(androidAPKPath)
}

// computeAPKSHA256URLSafe returns the URL-safe base64 SHA-256 (no padding) of
// the file at path. This is the exact format Android Enterprise expects for
// PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM.
func computeAPKSHA256URLSafe(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(hasher.Sum(nil)), nil
}

// HandleListTokens returns all enrollment tokens without their hashes.
func (h *AgentAPIHandler) HandleListTokens(c *gin.Context) {
	if h.db == nil || h.db.Pool == nil {
		c.JSON(http.StatusOK, []enrollmentTokenRecord{})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	rows, err := h.db.Pool.Query(ctx, `
		SELECT id, COALESCE(name, ''), COALESCE(description, ''), created_at, expires_at, used_at,
		       COALESCE(revoked, false), COALESCE(reusable, false), max_uses, COALESCE(uses, 0),
		       COALESCE(default_tags, '{}'), last_used_at
		FROM agent_enrollment_tokens
		WHERE org_id = $1
		ORDER BY created_at DESC
	`, org.ID)
	if err != nil {
		h.logger.Error("HandleListTokens: failed to query tokens", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list tokens"})
		return
	}
	defer rows.Close()

	tokens := []enrollmentTokenRecord{}
	for rows.Next() {
		var rec enrollmentTokenRecord
		if scanErr := rows.Scan(
			&rec.ID,
			&rec.Name,
			&rec.Description,
			&rec.CreatedAt,
			&rec.ExpiresAt,
			&rec.UsedAt,
			&rec.Revoked,
			&rec.Reusable,
			&rec.MaxUses,
			&rec.Uses,
			&rec.DefaultTags,
			&rec.LastUsedAt,
		); scanErr != nil {
			h.logger.Warn("HandleListTokens: failed to scan row", zap.Error(scanErr))
			continue
		}
		tokens = append(tokens, rec)
	}
	if rows.Err() != nil {
		h.logger.Warn("HandleListTokens: rows iteration error", zap.Error(rows.Err()))
	}

	c.JSON(http.StatusOK, tokens)
}

// HandleRevokeToken sets a token's revoked flag to true.
func (h *AgentAPIHandler) HandleRevokeToken(c *gin.Context) {
	tokenID := c.Param("token_id")
	if tokenID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token_id is required"})
		return
	}

	if h.db != nil && h.db.Pool != nil {
		ctx := c.Request.Context()
		org, err := orgctx.From(ctx)
		if err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
			return
		}
		tag, err := h.db.Pool.Exec(ctx,
			`UPDATE agent_enrollment_tokens SET revoked = true WHERE id = $1 AND org_id = $2`,
			tokenID, org.ID,
		)
		if err != nil {
			h.logger.Error("HandleRevokeToken: failed to revoke token",
				logsafe.String("token_id", tokenID), zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke token"})
			return
		}
		// Another tenant's token is not found, not revoked (v197).
		if tag.RowsAffected() == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "token not found"})
			return
		}
	}

	h.logger.Info("Enrollment token revoked", logsafe.String("token_id", tokenID))
	h.logAuditEvent("token.revoked", tokenID, "success", "admin action")
	h.logAuditEventToDB(c.Request.Context(), "token.revoked", tokenID, "success", "admin action")
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "id": tokenID})
}
