// Package access — per-user cross-pillar device correlation (IAM ⇄ Ziti ⇄ PAM).
//
// OpenIDX carries two per-user device registries that historically never met:
//
//	IAM   known_devices    — browser/endpoint fingerprints + a `trusted` flag,
//	                         written by the portal and the login risk engine.
//	Ziti  enrolled_agents  — endpoint agents, each with a Ziti "Device"
//	                         identity and posture/compliance reporting.
//
// Migration v80 added enrolled_agents.known_device_id, and the user-bound
// (OAuth) enrollment path now links the two. This file serves the correlated
// view: for one user, every device with its IAM trust state and its Ziti
// compliance/posture side by side, plus a device-scoped kill that severs the
// device's network access across pillars. PAM ties in at the user level (a
// privileged session records its user, not its device), so the device view
// links back to the user's access map rather than claiming per-device PAM.
//
// Registered admin-only in RegisterRoutes; every query carries an explicit
// org predicate (or is scoped through the org-verified user key).
package access

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/sessionend"
	"github.com/openidx/openidx/internal/revocation"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// DevicePostureSummary is one posture check's latest result for an agent.
type DevicePostureSummary struct {
	CheckType  string     `json:"check_type"`
	Status     string     `json:"status"`
	Severity   string     `json:"severity"`
	ReportedAt *time.Time `json:"reported_at,omitempty"`
}

// DeviceIAM is the IAM device-trust side of a correlated device.
type DeviceIAM struct {
	KnownDeviceID string     `json:"known_device_id"`
	Fingerprint   string     `json:"fingerprint"`
	Name          string     `json:"name"`
	DeviceType    string     `json:"device_type"`
	IPAddress     string     `json:"ip_address,omitempty"`
	Trusted       bool       `json:"trusted"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
}

// DeviceZiti is the Ziti endpoint-agent side of a correlated device.
type DeviceZiti struct {
	AgentID          string                 `json:"agent_id"`
	ZitiIdentityID   string                 `json:"ziti_identity_id,omitempty"`
	Status           string                 `json:"status"`
	Platform         string                 `json:"platform,omitempty"`
	ManagementMode   string                 `json:"management_mode,omitempty"`
	ComplianceStatus string                 `json:"compliance_status"`
	ComplianceScore  float64                `json:"compliance_score"`
	Posture          []DevicePostureSummary `json:"posture"`
	LastSeenAt       *time.Time             `json:"last_seen_at,omitempty"`
	// LastReportAt is the agent's last posture report, and Live whether it
	// falls within AGENT_LIVENESS_TIMEOUT: a device that is not live is not
	// trusted, whatever its last compliance said, so the person's own devices
	// page can say so (the Agent Fleet page already does). Live is absent
	// when the rule is off.
	LastReportAt *time.Time `json:"last_report_at,omitempty"`
	Live         *bool      `json:"live,omitempty"`
	// CredentialRefused is true while the server refuses the credential the
	// device's agent holds (credentialRefused): not offline, but turned away,
	// and enrolling the device again fixes it.
	CredentialRefused bool `json:"credential_refused,omitempty"`
}

// markLive fills DeviceZiti.Live from the liveness timeout, the same rule
// HandleListAgents applies for the fleet page.
func (s *Service) markLive(z *DeviceZiti, now time.Time) {
	if s.config == nil {
		return
	}
	timeout := s.config.AgentLiveness()
	if timeout <= 0 {
		return
	}
	live := z.LastReportAt != nil && now.Sub(*z.LastReportAt) <= timeout
	z.Live = &live
}

// UserDeviceEntry is one physical device correlated across pillars. Source is
// "linked" (present in both registries), "iam" (browser/known device only), or
// "ziti" (agent with no linked known_devices row — token-enrolled or legacy).
type UserDeviceEntry struct {
	Source string      `json:"source"`
	IAM    *DeviceIAM  `json:"iam,omitempty"`
	Ziti   *DeviceZiti `json:"ziti,omitempty"`
}

// UserDevicesResponse is the correlated device list for one user.
type UserDevicesResponse struct {
	UserID      string            `json:"user_id"`
	Username    string            `json:"username"`
	Devices     []UserDeviceEntry `json:"devices"`
	GeneratedAt time.Time         `json:"generated_at"`
}

// handleUserDevices returns the user's devices correlated across IAM and Ziti.
// GET /api/v1/access/users/:id/devices (admin)
func (s *Service) handleUserDevices(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.Param("id")

	username, _, err := s.verifyOrgUser(ctx, org.ID, userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	devices, err := s.collectUserDevices(ctx, org.ID, userID)
	if err != nil {
		s.logger.Error("handleUserDevices: aggregation failed",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to correlate devices"})
		return
	}

	c.JSON(http.StatusOK, UserDevicesResponse{
		UserID:      userID,
		Username:    username,
		Devices:     devices,
		GeneratedAt: time.Now().UTC(),
	})
}

// handleMyDevices returns the authenticated caller's own correlated devices
// (self-service; same correlation as the admin view, scoped to the caller).
// GET /api/v1/access/my-devices
func (s *Service) handleMyDevices(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userIDRaw, ok := c.Get("user_id")
	userID, _ := userIDRaw.(string)
	if !ok || userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	devices, err := s.collectUserDevices(ctx, org.ID, userID)
	if err != nil {
		s.logger.Error("handleMyDevices: aggregation failed",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to correlate devices"})
		return
	}
	c.JSON(http.StatusOK, UserDevicesResponse{
		UserID:      userID,
		Devices:     devices,
		GeneratedAt: time.Now().UTC(),
	})
}

// collectUserDevices correlates the two registries: every known_devices row
// (with its linked agent, if any) plus every agent not linked to a known
// device. Agent-side rows are enriched with their latest posture summary.
func (s *Service) collectUserDevices(ctx context.Context, orgID, userID string) ([]UserDeviceEntry, error) {
	entries := []UserDeviceEntry{}
	now := time.Now()

	// IAM known devices, LEFT JOINed to their linked agent (v80 link).
	rows, err := s.db.Pool.Query(ctx,
		`SELECT kd.id, kd.fingerprint, COALESCE(kd.name,''), COALESCE(kd.device_type,''),
		        COALESCE(kd.ip_address,''), kd.trusted, kd.last_seen_at,
		        ea.agent_id, COALESCE(ea.ziti_identity_id,''), COALESCE(ea.status,''),
		        COALESCE(ea.platform,''), COALESCE(ea.management_mode,''),
		        COALESCE(ea.compliance_status,'unknown'), COALESCE(ea.compliance_score,0),
		        ea.last_seen_at, ea.last_report_at, COALESCE(ea.auth_fail_count, 0)
		   FROM known_devices kd
		   LEFT JOIN enrolled_agents ea ON ea.known_device_id = kd.id
		  WHERE kd.user_id = $1 AND kd.org_id = $2
		  ORDER BY kd.last_seen_at DESC NULLS LAST, kd.created_at DESC`, userID, orgID)
	if err != nil {
		return nil, err
	}
	var agentIDs []string
	agentEntry := map[string]*DeviceZiti{}
	for rows.Next() {
		var iam DeviceIAM
		var agentID, zitiID, agentStatus, platform, mgmtMode, compStatus *string
		var compScore *float64
		var agentLastSeen, agentLastReport *time.Time
		var authFails int
		if err := rows.Scan(
			&iam.KnownDeviceID, &iam.Fingerprint, &iam.Name, &iam.DeviceType,
			&iam.IPAddress, &iam.Trusted, &iam.LastSeenAt,
			&agentID, &zitiID, &agentStatus, &platform, &mgmtMode,
			&compStatus, &compScore, &agentLastSeen, &agentLastReport, &authFails,
		); err != nil {
			rows.Close()
			return nil, err
		}
		iamCopy := iam
		entry := UserDeviceEntry{Source: "iam", IAM: &iamCopy}
		if agentID != nil && *agentID != "" {
			entry.Source = "linked"
			z := &DeviceZiti{
				AgentID:          *agentID,
				ZitiIdentityID:   derefStr(zitiID),
				Status:           derefStr(agentStatus),
				Platform:         derefStr(platform),
				ManagementMode:   derefStr(mgmtMode),
				ComplianceStatus: derefStr(compStatus),
				ComplianceScore:  derefFloat(compScore),
				Posture:          []DevicePostureSummary{},
				LastSeenAt:       agentLastSeen,
				LastReportAt:     agentLastReport,
			}
			z.CredentialRefused = credentialRefused(authFails, z.Status)
			s.markLive(z, now)
			entry.Ziti = z
			agentIDs = append(agentIDs, *agentID)
			agentEntry[*agentID] = z
		}
		entries = append(entries, entry)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Ziti agents with no linked known device (token-enrolled / legacy).
	aRows, err := s.db.Pool.Query(ctx,
		`SELECT agent_id, COALESCE(ziti_identity_id,''), COALESCE(status,''),
		        COALESCE(platform,''), COALESCE(management_mode,''),
		        COALESCE(compliance_status,'unknown'), COALESCE(compliance_score,0), last_seen_at, last_report_at,
		        auth_fail_count
		   FROM enrolled_agents
		  WHERE enrolled_by_user_id = $1 AND org_id = $2 AND known_device_id IS NULL
		  ORDER BY enrolled_at DESC`, userID, orgID)
	if err != nil {
		return nil, err
	}
	for aRows.Next() {
		z := &DeviceZiti{Posture: []DevicePostureSummary{}}
		var authFails int
		if err := aRows.Scan(&z.AgentID, &z.ZitiIdentityID, &z.Status, &z.Platform,
			&z.ManagementMode, &z.ComplianceStatus, &z.ComplianceScore, &z.LastSeenAt, &z.LastReportAt, &authFails); err != nil {
			aRows.Close()
			return nil, err
		}
		z.CredentialRefused = credentialRefused(authFails, z.Status)
		s.markLive(z, now)
		entries = append(entries, UserDeviceEntry{Source: "ziti", Ziti: z})
		agentIDs = append(agentIDs, z.AgentID)
		agentEntry[z.AgentID] = z
	}
	aRows.Close()
	if err := aRows.Err(); err != nil {
		return nil, err
	}

	// Attach each agent's latest posture result per check_type.
	if len(agentIDs) > 0 {
		if err := s.attachDevicePosture(ctx, orgID, agentIDs, agentEntry); err != nil {
			return nil, err
		}
	}

	return entries, nil
}

// attachDevicePosture fills the latest posture result per (agent, check_type)
// onto the matching DeviceZiti entries.
func (s *Service) attachDevicePosture(ctx context.Context, orgID string, agentIDs []string, byAgent map[string]*DeviceZiti) error {
	rows, err := s.db.Pool.Query(ctx,
		`SELECT DISTINCT ON (agent_id, check_type)
		        agent_id, check_type, status, COALESCE(severity,''), reported_at
		   FROM agent_posture_results
		  WHERE agent_id = ANY($1) AND org_id = $2
		  ORDER BY agent_id, check_type, reported_at DESC`, agentIDs, orgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var agentID string
		var p DevicePostureSummary
		if err := rows.Scan(&agentID, &p.CheckType, &p.Status, &p.Severity, &p.ReportedAt); err != nil {
			return err
		}
		if z := byAgent[agentID]; z != nil {
			z.Posture = append(z.Posture, p)
		}
	}
	return rows.Err()
}

// DeviceRevokeResult reports what a device-scoped revoke severed.
type DeviceRevokeResult struct {
	AgentID              string `json:"agent_id"`
	AgentRevoked         bool   `json:"agent_revoked"`
	ZitiIdentityDeleted  bool   `json:"ziti_identity_deleted"`
	ZitiEdgeSessions     int    `json:"ziti_edge_sessions_terminated"`
	ZitiAPISessions      int    `json:"ziti_api_sessions_terminated"`
	KnownDeviceUntrusted bool   `json:"known_device_untrusted"`
	ZitiControllerOnline bool   `json:"ziti_controller_online"`
	// RefreshTokensRevoked and OAuthSessionsRevoked are the IAM half of the
	// severance (v185). Until the refresh-token family recorded which device it
	// was issued to, this whole operation touched the overlay only: the revoked
	// phone could not dial a service and went on acting as the user over plain
	// HTTP for the life of its 30-day refresh token.
	RefreshTokensRevoked int64     `json:"iam_refresh_tokens_revoked"`
	OAuthSessionsRevoked int64     `json:"iam_sessions_revoked"`
	Warnings             []string  `json:"warnings,omitempty"`
	ExecutedAt           time.Time `json:"executed_at"`
}

// handleRevokeUserDevice severs one device's access across pillars: it
// terminates the agent's live Ziti sessions, deletes its Ziti Device identity,
// marks the enrolled_agent revoked, and untrusts the linked IAM known device.
// POST /api/v1/access/users/:id/devices/:agentId/revoke (admin)
func (s *Service) handleRevokeUserDevice(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.Param("id")
	agentID := c.Param("agentId")

	if _, _, err := s.verifyOrgUser(ctx, org.ID, userID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	// The agent must belong to this user, in this tenant.
	var zitiIdentityID, knownDeviceID, status string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(ziti_identity_id,''), COALESCE(known_device_id::text,''), status
		   FROM enrolled_agents WHERE agent_id = $1 AND enrolled_by_user_id = $2 AND org_id = $3`,
		agentID, userID, org.ID).Scan(&zitiIdentityID, &knownDeviceID, &status)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found for this user"})
		return
	}
	if status == agentStatusRetired {
		c.JSON(http.StatusConflict, gin.H{"error": "the device is retired; there is nothing to revoke"})
		return
	}

	var reqBody struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&reqBody)

	res := s.severDevice(c, org.ID, userID, agentID, zitiIdentityID, knownDeviceID, reqBody.Reason)

	c.JSON(http.StatusOK, res)
}

// handleRevokeMyDevice is the administrator's device revoke for one of the
// caller's own devices: the same severance, and the same way back (only an
// administrator's Reinstate). Another person's device is not found. No second
// factor is asked: ending access is not the thing to interrupt.
// POST /api/v1/access/my-devices/:agentId/revoke
func (s *Service) handleRevokeMyDevice(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	agentID := c.Param("agentId")

	var zitiIdentityID, knownDeviceID, status string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(ziti_identity_id,''), COALESCE(known_device_id::text,''), status
		   FROM enrolled_agents WHERE agent_id = $1 AND enrolled_by_user_id = $2::uuid AND org_id = $3`,
		agentID, userID, org.ID).Scan(&zitiIdentityID, &knownDeviceID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}
	if err != nil {
		s.logger.Error("own device revoke: read failed",
			zap.String("agent_id", logsafe.Clean(agentID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke the device"})
		return
	}
	// A retired device is out of the fleet; marking it revoked would bring its
	// fingerprint back under the key.
	if status == agentStatusRetired {
		c.JSON(http.StatusConflict, gin.H{"error": "the device is retired; there is nothing to revoke"})
		return
	}

	res := s.severDevice(c, org.ID, userID, agentID, zitiIdentityID, knownDeviceID, "revoked by its user")
	if !res.AgentRevoked {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke the device", "result": res})
		return
	}
	c.JSON(http.StatusOK, res)
}

// severDevice revokes one user's device and records who did it and why.
func (s *Service) severDevice(c *gin.Context, orgID, userID, agentID, zitiIdentityID, knownDeviceID, reason string) *DeviceRevokeResult {
	ctx := c.Request.Context()
	res := s.executeDeviceRevoke(ctx, orgID, agentID, zitiIdentityID, knownDeviceID)

	// Recompute the user's #device-trusted overlay attribute right away: if
	// this was their last trusted device, dial policies keyed on device trust
	// must stop matching now, not on the next 5-minute staleness pass.
	if zm := s.ziti(); zm != nil {
		if err := zm.SyncDeviceTrustForUser(ctx, userID); err != nil {
			s.logger.Warn("device revoke: device-trust attribute resync failed",
				zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		}
	}

	if s.auditService != nil {
		if err := s.auditService.RecordEvent(ctx, "openidx", "device.revoked", "", userID, c.ClientIP(),
			map[string]interface{}{
				"actor_id":                      c.GetString("user_id"),
				"agent_id":                      agentID,
				"reason":                        reason,
				"ziti_identity_deleted":         res.ZitiIdentityDeleted,
				"ziti_edge_sessions_terminated": res.ZitiEdgeSessions,
				"ziti_api_sessions_terminated":  res.ZitiAPISessions,
				"known_device_untrusted":        res.KnownDeviceUntrusted,
				"iam_refresh_tokens_revoked":    res.RefreshTokensRevoked,
				"iam_sessions_revoked":          res.OAuthSessionsRevoked,
			}); err != nil {
			s.logger.Warn("device revoke: unified audit write failed", zap.Error(err))
		}
	}
	s.logAuditEvent(c, "device_revoked", agentID, "enrolled_agent", map[string]interface{}{
		"user_id": userID, "reason": reason,
	})
	return res
}

// executeDeviceRevoke performs the cross-pillar device severance. Best-effort:
// each pillar failing is a warning, never aborts the rest.
func (s *Service) executeDeviceRevoke(ctx context.Context, orgID, agentID, zitiIdentityID, knownDeviceID string) *DeviceRevokeResult {
	res := &DeviceRevokeResult{AgentID: agentID, ExecutedAt: time.Now().UTC()}
	safeAgentID := logsafe.Clean(agentID)
	warn := func(step string, err error) {
		s.logger.Warn("device revoke: step failed",
			zap.String("step", step), zap.String("agent_id", safeAgentID), zap.Error(err))
		res.Warnings = append(res.Warnings, step+": "+err.Error())
	}

	// Ziti: sever live circuits + delete the Device identity on the controller.
	zm := s.ziti()
	res.ZitiControllerOnline = zm != nil
	if zm != nil && zitiIdentityID != "" {
		if edge, api, err := zm.TerminateIdentitySessions(ctx, zitiIdentityID); err != nil {
			warn("terminate_ziti_sessions", err)
		} else {
			res.ZitiEdgeSessions, res.ZitiAPISessions = edge, api
		}
		if err := zm.DeleteIdentity(ctx, zitiIdentityID); err != nil {
			warn("delete_ziti_identity", err)
		} else {
			res.ZitiIdentityDeleted = true
		}
	} else if zitiIdentityID != "" {
		res.Warnings = append(res.Warnings,
			"ziti: controller not connected — network sessions not severed (the identity is kept on the device; revoke it again once connected)")
	}

	// Ziti mirror + IAM: mark the agent revoked and untrust the known device.
	// An identity that could not be deleted stays named on the row, so revoking
	// again tries it again.
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE enrolled_agents SET status = 'revoked', compliance_status = 'unknown',
		        ziti_identity_id = CASE WHEN $3 THEN NULL ELSE ziti_identity_id END
		  WHERE agent_id = $1 AND org_id = $2`,
		agentID, orgID, res.ZitiIdentityDeleted); err != nil {
		warn("revoke_agent", err)
	} else {
		res.AgentRevoked = true
	}
	if knownDeviceID != "" {
		if tag, err := s.db.Pool.Exec(ctx,
			`UPDATE known_devices SET trusted = false WHERE id = $1 AND org_id = $2`,
			knownDeviceID, orgID); err != nil {
			warn("untrust_known_device", err)
		} else if tag.RowsAffected() > 0 {
			res.KnownDeviceUntrusted = true
		}
		// A request still waiting for the device's trust goes with it, so that
		// approving it later does not hand the trust back.
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE device_trust_requests SET status = 'expired'
			  WHERE device_id = $1 AND org_id = $2 AND status = 'pending'`,
			knownDeviceID, orgID); err != nil {
			warn("close_trust_requests", err)
		}
	}

	// IAM: the tokens this device holds. See revokeDeviceTokens.
	s.revokeDeviceTokens(ctx, orgID, agentID, res, warn)

	s.logger.Info("device revoked across pillars",
		zap.String("agent_id", safeAgentID),
		zap.Bool("ziti_identity_deleted", res.ZitiIdentityDeleted),
		zap.Int("ziti_edge_sessions", res.ZitiEdgeSessions),
		zap.Bool("known_device_untrusted", res.KnownDeviceUntrusted),
		zap.Int64("refresh_tokens_revoked", res.RefreshTokensRevoked),
		zap.Int64("oauth_sessions_revoked", res.OAuthSessionsRevoked))
	return res
}

// openSessionsOfDevice lists the login sessions, not yet revoked, that any
// refresh token of the agent was issued on, whatever became of the token.
func (s *Service) openSessionsOfDevice(ctx context.Context, orgID, agentID string) ([]string, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT DISTINCT se.id::text
		  FROM oauth_refresh_tokens t JOIN sessions se ON se.id = t.session_id AND se.org_id = t.org_id
		 WHERE t.agent_id = $1 AND t.org_id = $2 AND COALESCE(se.revoked, false) = false`,
		agentID, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// revokeDeviceTokens severs the OAuth half of a device revoke: every
// refresh-token family bound to this agent (v185), and the login sessions those
// families ran under.
//
// WHY IT IS TWO STEPS. Revoking the refresh rows stops the device MINTING a new
// access token; the refresh grant (internal/oauth/service.go) also reads the
// revoked_session:<id> marker and the session's row, and marking the sessions
// revoked is what the console's session list reads too. A device can hold
// several chains — one per sign-in — so both sets are collected from the rows
// rather than assumed to be one.
//
// The marker also ends the application sessions signed in from those login
// sessions, and their open connections (proxy_session_cut.go).
//
// WHAT IT DOES NOT DO, said rather than implied: an application session signed
// in from a login session that holds no live refresh token of this agent, a
// browser on the device among them, is not ended. And the access token already in the
// device's memory keeps working until it expires, because nothing on the
// request path consults the session marker — only the refresh grant does. That
// window is the client's access_token_lifetime, one hour for the native clients,
// against the thirty days it was before this existed. Closing it entirely means
// the auth middleware reading the marker on every request, which is a cost on
// every request and a change of its own.
func (s *Service) revokeDeviceTokens(ctx context.Context, orgID, agentID string, res *DeviceRevokeResult, warn func(string, error)) {
	if s.db == nil || s.db.Pool == nil || agentID == "" || orgID == "" {
		return
	}

	// One statement does the revoke and reports which sessions were behind it,
	// so a chain that is revoked can never fail to have its session collected.
	rows, err := s.db.Pool.Query(ctx, `
		UPDATE oauth_refresh_tokens SET revoked_at = NOW()
		 WHERE agent_id = $1 AND org_id = $2 AND revoked_at IS NULL
		 RETURNING COALESCE(session_id::text, '')`,
		agentID, orgID)
	if err != nil {
		warn("revoke_device_refresh_tokens", err)
		return
	}
	sessionIDs := map[string]struct{}{}
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			continue
		}
		res.RefreshTokensRevoked++
		if sid != "" {
			sessionIDs[sid] = struct{}{}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		warn("revoke_device_refresh_tokens", err)
	}
	// A login session outlives the refresh token that ties it to the device: a
	// token revoked earlier leaves the session, and the application sessions
	// signed in from it, open.
	if open, err := s.openSessionsOfDevice(ctx, orgID, agentID); err != nil {
		warn("device_sessions", err)
	} else {
		for _, sid := range open {
			sessionIDs[sid] = struct{}{}
		}
	}
	if len(sessionIDs) == 0 {
		return
	}

	ids := make([]string, 0, len(sessionIDs))
	for id := range sessionIDs {
		ids = append(ids, id)
	}

	// Every other chain those sessions hold goes too, since the sessions end
	// below. A refresh token issued on one of them to another client -- an
	// application the same browser session signed into -- names no agent, so
	// the statement above did not reach it, and with only the marker behind
	// it, it went on refreshing whenever Redis was down or came back empty.
	if n, err := sessionend.RevokeRefreshTokens(ctx, s.db.Pool, orgID, ids); err != nil {
		warn("revoke_session_refresh_tokens", err)
	} else {
		res.RefreshTokensRevoked += n
	}

	// The marker is what the refresh grant honours, so publish it before the
	// row update: if the process dies between the two, a stopped session is
	// better than a session that still refreshes.
	if s.redis != nil && s.redis.Client != nil {
		for _, id := range ids {
			if err := s.redis.RevocationDB().Set(ctx, "revoked_session:"+id, "1", killSwitchRedisMarkerTTL).Err(); err != nil {
				warn("revocation_marker", err)
				break
			}
			revocation.SignalSessionEnded(ctx, s.redis.RevocationDB(), id)
		}
	}

	// Captured before the rows are revoked: the relying parties the sessions
	// reached are told through backchannel_logout_pending
	// (internal/common/sessionend).
	if err := sessionend.ForSessions(ctx, s.db.Pool, orgID, ids); err != nil {
		warn("backchannel_logout_capture", err)
	}
	if tag, err := s.db.Pool.Exec(ctx,
		`UPDATE sessions SET revoked = true, revoked_at = NOW()
		  WHERE id::text = ANY($1) AND org_id = $2 AND (revoked IS NULL OR revoked = false)`,
		ids, orgID); err != nil {
		warn("revoke_device_sessions", err)
	} else {
		res.OAuthSessionsRevoked = tag.RowsAffected()
	}
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefFloat(f *float64) float64 {
	if f == nil {
		return 0
	}
	return *f
}
