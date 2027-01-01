// Package access — cross-pillar kill switch.
//
// The unified-store counterpart to the access map: one admin action that
// severs a user's live access across all three pillars at once —
//
//	IAM:  revoke identity sessions (+ Redis revocation markers the
//	      oauth-service honors on every refresh grant),
//	PAM:  revoke active vault checkouts, expire direct vault grants, revoke
//	      JIT elevations, terminate live Guacamole sessions; expire the
//	      user's own PAM entry grants, revoke their pending and approved
//	      launch approvals, release their exclusive leases, end their live
//	      PAM entry sessions on the broker, and end their brokered SSH and
//	      cloud sessions in the ledger,
//	Ziti: terminate the identity's edge + API sessions on the controller
//	      (severing live circuits), for the user identity and any device
//	      identities the user enrolled.
//
// With disable_user=true the account is also disabled and the user's Ziti
// identity is deleted immediately (the 30s deprovision sweep would otherwise
// pick it up on the next tick).
//
// Every step is best-effort and idempotent: one pillar failing must not stop
// the others from being severed. The response reports exactly what happened.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/sessionend"
	"github.com/openidx/openidx/internal/common/ssfsignal"
	"github.com/openidx/openidx/internal/revocation"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/pamgrant"
)

// killSwitchRedisMarkerTTL mirrors identity's revokedSessionTTL: markers must
// outlive the longest refresh-token lifetime.
const killSwitchRedisMarkerTTL = 30 * 24 * time.Hour

// KillSwitchResult reports what the kill switch severed, per pillar.
type KillSwitchResult struct {
	UserID          string `json:"user_id"`
	Username        string `json:"username"`
	UserDisabled    bool   `json:"user_disabled"`
	SessionsRevoked int64  `json:"iam_sessions_revoked"`
	// RefreshTokensRevoked counts the refresh tokens revoked in the database:
	// every one the user held, bound to a session or not. This, not the
	// session rows, is what stops the refresh grant with Redis in any state.
	RefreshTokensRevoked int64 `json:"iam_refresh_tokens_revoked"`
	// AccessTokensRevoked is the per-user token cutoff. Distinct from
	// RefreshTokensRevoked: revoking the refresh tokens stops the refresh
	// grant, while this is what makes /oauth/userinfo and /oauth/introspect
	// refuse the access token the user is already holding.
	AccessTokensRevoked bool  `json:"iam_access_tokens_revoked"`
	APIKeysRevoked      int64 `json:"iam_api_keys_revoked"`
	// ProxySessionsRevoked counts the user's sessions on published applications
	// that the press ended. A session whose blob the press could not delete is
	// still refused: the user's revocation mark is read on every cookie request.
	ProxySessionsRevoked int64 `json:"proxy_sessions_revoked"`
	CheckoutsRevoked     int64 `json:"pam_checkouts_revoked"`
	VaultGrantsExpired   int64 `json:"pam_vault_grants_expired"`
	JITGrantsRevoked     int64 `json:"pam_jit_grants_revoked"`
	GuacSessionsKilled   int   `json:"pam_privileged_sessions_terminated"`
	// The PAM entry surface. Until these were added the emergency control
	// left a user holding every PAM connection grant they had, every launch
	// approval already given to them, every exclusive lease, every live entry
	// session, every vendor link they had issued (retired in D2, the table
	// dropped in migration 236) and every brokered SSH or cloud session, and
	// the response said nothing about any of it.
	PamEntryGrantsExpired    int64 `json:"pam_entry_grants_expired"`
	PamEntryApprovalsRevoked int64 `json:"pam_entry_approvals_revoked"`
	PamEntryLeasesReleased   int64 `json:"pam_entry_leases_released"`
	PamEntrySessionsEnded    int   `json:"pam_entry_sessions_ended"`
	// BrokeredSessionsEnded counts ledger rows. The short-lived SSH
	// certificates and cloud credentials those sessions issued cannot be
	// recalled; they expire by their own TTL, and a warning says so whenever
	// this is above zero.
	BrokeredSessionsEnded int64 `json:"pam_brokered_sessions_ended"`
	// ModerationsEnded counts the moderations the user asked for or
	// moderates. A session one admitted ends with it, on the next lifecycle
	// tick.
	ModerationsEnded    int64 `json:"pam_moderations_ended"`
	ZitiEdgeSessions    int   `json:"ziti_edge_sessions_terminated"`
	ZitiAPISessions     int   `json:"ziti_api_sessions_terminated"`
	ZitiIdentityDeleted bool  `json:"ziti_identity_deleted"`
	// DevicesSuspended is how many of the user's active agents a disabling
	// kill switch suspended.
	DevicesSuspended int `json:"devices_suspended"`
	// DevicesQuarantined is how many of them quarantine_devices holds until
	// an administrator reinstates them.
	DevicesQuarantined   int  `json:"devices_quarantined"`
	ZitiControllerOnline bool `json:"ziti_controller_online"`
	// OpenConnectionsClosed counts the connections of the user on published
	// applications that the replicas answering closed for this press.
	OpenConnectionsClosed int `json:"open_connections_closed"`
	// OpenConnectionsNotReached says what the press could not close or could
	// not confirm: a replica that did not answer, or a route whose data path is
	// at the edge. Empty when there is nothing; each entry is also a warning.
	OpenConnectionsNotReached []string  `json:"open_connections_not_reached"`
	Warnings                  []string  `json:"warnings,omitempty"`
	ExecutedAt                time.Time `json:"executed_at"`
}

// handleUserKillSwitch severs one user's live access across IAM, PAM and Ziti.
// POST /api/v1/access/users/:id/kill-switch (admin)
//
// Body: {"reason": "...", "disable_user": bool, "quarantine_devices": bool}
func (s *Service) handleUserKillSwitch(c *gin.Context) {
	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.Param("id")

	var req struct {
		Reason      string `json:"reason"`
		DisableUser bool   `json:"disable_user"`
		// QuarantineDevices takes the overlay access of the user's devices
		// until an administrator reinstates them.
		QuarantineDevices bool `json:"quarantine_devices"`
	}
	_ = c.ShouldBindJSON(&req) // every field is optional

	username, _, err := s.verifyOrgUser(ctx, org.ID, userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	actorID, _ := c.Get("user_id")
	actorIDStr, _ := actorID.(string)
	if actorIDStr == userID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "refusing to kill-switch your own account"})
		return
	}

	result := s.executeKillSwitch(ctx, org.ID, userID, username, actorIDStr, req.Reason, req.DisableUser)
	if req.QuarantineDevices {
		result.DevicesQuarantined = s.quarantineUserDevices(ctx, org.ID, userID, result)
	}

	// Cross-pillar audit: one unified event carrying the full severance
	// summary, visible in the same stream as the ziti/guacamole activity it
	// terminated.
	if s.auditService != nil {
		details := map[string]interface{}{
			"actor_id":                       actorIDStr,
			"reason":                         req.Reason,
			"user_disabled":                  result.UserDisabled,
			"iam_sessions_revoked":           result.SessionsRevoked,
			"proxy_sessions_revoked":         result.ProxySessionsRevoked,
			"iam_refresh_tokens_revoked":     result.RefreshTokensRevoked,
			"iam_access_tokens_revoked":      result.AccessTokensRevoked,
			"iam_api_keys_revoked":           result.APIKeysRevoked,
			"pam_checkouts_revoked":          result.CheckoutsRevoked,
			"pam_vault_grants_expired":       result.VaultGrantsExpired,
			"pam_jit_grants_revoked":         result.JITGrantsRevoked,
			"pam_privileged_sessions_killed": result.GuacSessionsKilled,
			"pam_entry_grants_expired":       result.PamEntryGrantsExpired,
			"pam_entry_approvals_revoked":    result.PamEntryApprovalsRevoked,
			"pam_entry_leases_released":      result.PamEntryLeasesReleased,
			"pam_entry_sessions_ended":       result.PamEntrySessionsEnded,
			"pam_brokered_sessions_ended":    result.BrokeredSessionsEnded,
			"pam_moderations_ended":          result.ModerationsEnded,
			"ziti_edge_sessions_terminated":  result.ZitiEdgeSessions,
			"ziti_api_sessions_terminated":   result.ZitiAPISessions,
			"ziti_identity_deleted":          result.ZitiIdentityDeleted,
			"open_connections_closed":        result.OpenConnectionsClosed,
			"devices_quarantined":            result.DevicesQuarantined,
		}
		if err := s.auditService.RecordEvent(ctx, "openidx", "user.kill_switch", "", userID, c.ClientIP(), details); err != nil {
			s.logger.Warn("kill-switch: unified audit write failed", zap.Error(err))
		}
	}
	s.logAuditEvent(c, "user_kill_switch", userID, "user", map[string]interface{}{
		"reason":                  req.Reason,
		"disable_user":            req.DisableUser,
		"open_connections_closed": result.OpenConnectionsClosed,
	})

	c.JSON(http.StatusOK, result)
}

// executeKillSwitch runs the three-pillar severance. Each step is best-effort:
// failures are collected as warnings, never abort the remaining pillars.
func (s *Service) executeKillSwitch(ctx context.Context, orgID, userID, username, actorID, reason string, disableUser bool) *KillSwitchResult {
	res := &KillSwitchResult{
		UserID:     userID,
		Username:   username,
		ExecutedAt: time.Now().UTC(),

		OpenConnectionsNotReached: []string{},
	}
	pressed := time.Now()
	var proxyRouteIDs []string
	safeUserID := logsafe.Clean(userID)
	warn := func(step string, err error) {
		s.logger.Warn("kill-switch: step failed",
			zap.String("step", step), zap.String("user_id", safeUserID), zap.Error(err))
		res.Warnings = append(res.Warnings, step+": "+err.Error())
	}

	// ---- IAM: disable first (blocks new logins before we sever live state) ----
	if disableUser {
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE users SET enabled = false, updated_at = NOW() WHERE id = $1 AND org_id = $2`,
			userID, orgID); err != nil {
			warn("disable_user", err)
		} else {
			res.UserDisabled = true
			// Tell the SSF receivers too. A containment that only this
			// product knows about leaves the same account alive at every
			// partner that subscribed to account-disabled.
			if serr := ssfsignal.Enqueue(ctx, s.db.Pool, ssfsignal.Signal{
				OrgID: orgID, SubjectID: userID, Claims: map[string]any{"reason": "kill_switch"},
			}); serr != nil {
				warn("signal_account_disabled", serr)
			}
		}
	}

	// Collect live session ids, publish the cross-service revocation markers
	// (same contract as identity's deprovisionUser), then revoke the rows.
	rows, err := s.db.Pool.Query(ctx,
		`SELECT id FROM sessions WHERE user_id = $1 AND org_id = $2
		  AND (revoked IS NULL OR revoked = false)`, userID, orgID)
	if err != nil {
		warn("list_sessions", err)
	} else {
		var sessionIDs []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err == nil {
				sessionIDs = append(sessionIDs, id)
			}
		}
		rows.Close()
		if s.redis != nil {
			for _, id := range sessionIDs {
				if err := s.redis.RevocationDB().Set(ctx, "revoked_session:"+id, "1", killSwitchRedisMarkerTTL).Err(); err != nil {
					warn("revocation_marker", err)
					break
				}
			}
		}
	}

	// Those markers stop the REFRESH grant. They are not what /oauth/userinfo
	// or /oauth/introspect read, so until this line the access token in a
	// compromised account's browser survived the kill switch for the rest of
	// its hour -- while an access-review revocation, the least urgent control
	// in the product, cut the same tokens immediately. Reported like every
	// other step here rather than swallowed: a kill switch that could not cut
	// the tokens must say so in its result.
	if s.redis != nil {
		if err := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); err != nil {
			warn("revoke_access_tokens", err)
		} else {
			res.AccessTokensRevoked = true
		}
	}
	// Captured before the rows are revoked: the relying parties the sessions
	// reached are told through backchannel_logout_pending
	// (internal/common/sessionend). Reported like every other step.
	if err := sessionend.ForUser(ctx, s.db.Pool, orgID, userID); err != nil {
		warn("backchannel_logout_capture", err)
	}
	// What the account can still mint, in the database: every refresh token
	// it holds, bound to a session or not. The markers above live in Redis,
	// and down or restarted empty they stop nothing, so with only them the
	// sessions this revokes went on refreshing -- and a refresh token the
	// device authorization grant issued, bound to no session, was not reached
	// at all. Reported like every other step.
	if n, err := sessionend.RevokeUserRefreshTokens(ctx, s.db.Pool, orgID, userID, ""); err != nil {
		warn("revoke_refresh_tokens", err)
	} else {
		res.RefreshTokensRevoked = n
	}
	if tag, err := s.db.Pool.Exec(ctx,
		`UPDATE sessions SET revoked = true, revoked_at = NOW()
		  WHERE user_id = $1 AND org_id = $2 AND (revoked IS NULL OR revoked = false)`,
		userID, orgID); err != nil {
		warn("revoke_sessions", err)
	} else {
		res.SessionsRevoked = tag.RowsAffected()
	}

	// Application sessions on published routes. The proxy refuses a session whose
	// user has a revocation mark at or after the session's date, on every cookie
	// request, so the mark written above already cuts them. Ending the rows and
	// blobs here makes the session list and the sessions agree with that at once.
	// Found by user, not by organization: a session carries the organization of
	// the route it was signed in on, and the caller's right over the user was
	// checked by handleUserKillSwitch.
	if proxyRows, err := s.db.Pool.Query(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore kill switch on one user; ends that user's application sessions in every organization, and the caller's right over the user was checked in handleUserKillSwitch
		`UPDATE proxy_sessions SET revoked = true
		  WHERE user_id = $1 AND (revoked IS NULL OR revoked = false) AND expires_at > NOW()
		  RETURNING session_token, COALESCE(route_id::text, '')`, userID); err != nil {
		warn("revoke_proxy_sessions", err)
	} else {
		var tokenHashes []string
		for proxyRows.Next() {
			var h, routeID string
			if err := proxyRows.Scan(&h, &routeID); err == nil {
				tokenHashes = append(tokenHashes, h)
				if routeID != "" {
					proxyRouteIDs = append(proxyRouteIDs, routeID)
				}
			}
		}
		rowsErr := proxyRows.Err()
		proxyRows.Close()
		if rowsErr != nil {
			warn("revoke_proxy_sessions", rowsErr)
		}
		res.ProxySessionsRevoked = int64(len(tokenHashes))
		undeleted := 0
		var delErr error
		for _, h := range tokenHashes {
			if s.redis == nil {
				undeleted++
				continue
			}
			if err := s.redis.Client.Del(ctx, "proxy_session:"+h).Err(); err != nil {
				undeleted++
				delErr = err
			}
		}
		if undeleted > 0 {
			msg := fmt.Sprintf("%d application session(s) are marked revoked but could not be removed from the session store", undeleted)
			if res.AccessTokensRevoked {
				msg += "; the revocation mark still refuses them"
			} else {
				msg += ", and no revocation mark stands for the user, so they stay usable until they expire"
			}
			if delErr != nil {
				msg += fmt.Sprintf(" (last error: %v)", delErr)
			}
			warn("revoke_proxy_sessions", errors.New(msg))
		}
	}

	// The mark and the session writes stand: close what is open here, and have
	// the other replicas do the same. Their answers are read at the end.
	liveCut := s.signalLiveCut(ctx, userID, pressed)

	// API keys are standing credentials, not live sessions — they are revoked
	// only when the account itself is being disabled.
	if disableUser {
		if tag, err := s.db.Pool.Exec(ctx,
			`UPDATE api_keys SET status = 'revoked' WHERE user_id = $1 AND org_id = $2 AND status = 'active'`,
			userID, orgID); err != nil {
			warn("revoke_api_keys", err)
		} else {
			res.APIKeysRevoked = tag.RowsAffected()
		}
	}

	// ---- PAM: leases, direct grants, JIT elevations, live sessions ----
	if tag, err := s.db.Pool.Exec(ctx,
		`UPDATE vault_checkouts SET status = 'revoked', returned_at = NOW()
		  WHERE principal_id = $1 AND org_id = $2 AND status = 'active'`,
		userID, orgID); err != nil {
		warn("revoke_vault_checkouts", err)
	} else {
		res.CheckoutsRevoked = tag.RowsAffected()
	}
	if tag, err := s.db.Pool.Exec(ctx,
		`UPDATE vault_access_grants SET expires_at = NOW()
		  WHERE principal_type = 'user' AND principal_id = $1 AND org_id = $2
		    AND (expires_at IS NULL OR expires_at > NOW())`,
		userID, orgID); err != nil {
		warn("expire_vault_grants", err)
	} else {
		res.VaultGrantsExpired = tag.RowsAffected()
	}
	// Time-bound elevations. This used to revoke jit_grants, a table nothing in
	// the product has ever written -- so the emergency control left the user
	// holding every elevated role the approval workflow had actually granted
	// them, and reported 0, which on this response reads as "they held none".
	// internal/jitgrant ends them against the rows that exist and returns how
	// many, which is what this number now is.
	if n, err := jitgrant.EndAllForUser(ctx, s.db.Pool, userID, orgID); err != nil {
		warn("revoke_jit_elevations", err)
		res.JITGrantsRevoked = n
	} else {
		res.JITGrantsRevoked = n
	}

	res.GuacSessionsKilled = s.terminateUserGuacSessions(ctx, orgID, userID, warn)

	// ---- PAM entries: grants, approvals, leases, live sessions, links ----
	//
	// pamEntryAllowed decides connect and reveal from pam_entry_grants at the
	// moment of the call, never from the token, so expiring the user's own
	// grants is what stops the next launch. The five writes live in
	// internal/pamgrant, shared with deprovisionUser and the lifecycle sweep,
	// and each is reported here by name: one table refusing must not hide
	// behind the others succeeding.
	pam, pamErrs := pamgrant.EndForUser(ctx, s.db.Pool, userID, orgID)
	for _, err := range pamErrs {
		var step *pamgrant.StepError
		if errors.As(err, &step) {
			warn(step.Step, step.Err)
		} else {
			warn("pam_entry_surface", err)
		}
	}
	res.PamEntryGrantsExpired = pam.GrantsExpired
	res.PamEntryApprovalsRevoked = pam.ApprovalsRevoked
	res.PamEntryLeasesReleased = pam.LeasesReleased
	res.BrokeredSessionsEnded = pam.BrokeredEnded
	res.ModerationsEnded = pam.ModerationsEnded
	if res.BrokeredSessionsEnded > 0 {
		// The ledger is ended; the SSH certificates and cloud credentials it
		// recorded are already in the user's hands, there is no revocation list
		// for either kind, and they expire by their TTL. Reported, not hidden.
		res.Warnings = append(res.Warnings,
			"brokered_sessions: ended in the ledger; the SSH certificates and cloud credentials they issued cannot be recalled and expire by their TTL")
	}
	// The live entry sessions need the broker, so they stay here.
	res.PamEntrySessionsEnded = s.endUserPamEntrySessions(ctx, orgID, userID, sessionEndKillSwitch, actorID, warn)

	// ---- Ziti: sever live circuits on the controller ----
	zm := s.ziti()
	res.ZitiControllerOnline = zm != nil

	// The user's own (User-type) identity, plus any device identities from
	// agents this user enrolled. Device rows carry user_id too; only the user's
	// own one, which names no agent, may be deleted below.
	var zitiIDs []string
	var userZitiRowID, userZitiID string
	idRows, err := s.db.Pool.Query(ctx,
		`SELECT id, ziti_id, agent_id IS NULL FROM ziti_identities
		  WHERE user_id = $1 AND org_id = $2 AND COALESCE(ziti_id, '') <> ''`,
		userID, orgID)
	if err != nil {
		warn("list_user_identities", err)
	} else {
		for idRows.Next() {
			var rowID, zid string
			var own bool
			if err := idRows.Scan(&rowID, &zid, &own); err != nil {
				continue
			}
			zitiIDs = append(zitiIDs, zid)
			if own {
				userZitiRowID, userZitiID = rowID, zid
			}
		}
		idRows.Close()
	}
	agentRows, err := s.db.Pool.Query(ctx,
		`SELECT ziti_identity_id FROM enrolled_agents
		  WHERE enrolled_by_user_id = $1 AND org_id = $2 AND ziti_identity_id IS NOT NULL AND ziti_identity_id <> ''`,
		userID, orgID)
	if err != nil {
		warn("list_device_identities", err)
	} else {
		for agentRows.Next() {
			var zid string
			if err := agentRows.Scan(&zid); err == nil && zid != "" && !slices.Contains(zitiIDs, zid) {
				zitiIDs = append(zitiIDs, zid)
			}
		}
		agentRows.Close()
	}

	if zm != nil {
		for _, zid := range zitiIDs {
			edge, api, err := zm.TerminateIdentitySessions(ctx, zid)
			res.ZitiEdgeSessions += edge
			res.ZitiAPISessions += api
			if err != nil {
				warn("terminate_ziti_sessions", err)
			}
		}
		// Disabling the account = full network deprovision, immediately rather
		// than on the next 30s sweep tick. Device identities are left in place
		// here (their sessions are severed above; the deprovision sweep removes
		// them if the account stays disabled): a device may be re-assigned, and
		// the posture/agent lifecycle owns its teardown. Its agents are
		// suspended, though, and their identities re-synced: a suspended
		// device carries no trust and none of the user's access, so it cannot
		// dial straight back in while the identity waits for that lifecycle.
		if disableUser {
			res.DevicesSuspended = s.suspendUserDevices(ctx, zm, orgID, userID, warn)
		}
		if disableUser && userZitiID != "" {
			if err := zm.DeleteIdentity(ctx, userZitiID); err != nil {
				warn("delete_ziti_identity", err)
			} else {
				if _, err := s.db.Pool.Exec(ctx,
					`DELETE FROM ziti_identities WHERE id = $1 AND org_id = $2`,
					userZitiRowID, orgID); err != nil {
					warn("delete_ziti_identity_row", err)
				}
				res.ZitiIdentityDeleted = true
			}
		}
	} else if len(zitiIDs) > 0 {
		res.Warnings = append(res.Warnings,
			"ziti: controller not connected — network sessions not severed (deprovision sweep will reconcile once connected)")
	}

	s.reportLiveCut(ctx, liveCut, res, proxyRouteIDs, warn)

	s.logger.Info("kill-switch executed",
		zap.String("user_id", safeUserID),
		zap.String("actor_id", logsafe.Clean(actorID)),
		zap.String("reason", logsafe.Clean(reason)),
		zap.Bool("disable_user", disableUser),
		zap.Int64("sessions_revoked", res.SessionsRevoked),
		zap.Int64("proxy_sessions_revoked", res.ProxySessionsRevoked),
		zap.Int64("checkouts_revoked", res.CheckoutsRevoked),
		zap.Int("guac_sessions_killed", res.GuacSessionsKilled),
		zap.Int64("pam_entry_grants_expired", res.PamEntryGrantsExpired),
		zap.Int64("pam_entry_approvals_revoked", res.PamEntryApprovalsRevoked),
		zap.Int64("pam_entry_leases_released", res.PamEntryLeasesReleased),
		zap.Int("pam_entry_sessions_ended", res.PamEntrySessionsEnded),
		zap.Int64("brokered_sessions_ended", res.BrokeredSessionsEnded),
		zap.Int64("moderations_ended", res.ModerationsEnded),
		zap.Int("ziti_edge_sessions", res.ZitiEdgeSessions),
		zap.Int("ziti_api_sessions", res.ZitiAPISessions))

	return res
}

// terminateUserGuacSessions force-terminates the user's active Guacamole
// sessions via the Guacamole API and marks the tracking rows. Rows are only
// marked terminated after the controller call succeeds (or when Guacamole is
// unreachable about a session it no longer knows), so the DB never claims a
// termination that didn't happen.
func (s *Service) terminateUserGuacSessions(ctx context.Context, orgID, userID string, warn func(string, error)) int {
	rows, err := s.db.Pool.Query(ctx,
		`SELECT id, COALESCE(guac_session_uuid, '') FROM guacamole_sessions
		  WHERE user_id = $1 AND org_id = $2 AND status = 'active'`, userID, orgID)
	if err != nil {
		warn("list_guac_sessions", err)
		return 0
	}
	type sess struct{ rowID, uuid string }
	var sessions []sess
	for rows.Next() {
		var g sess
		if err := rows.Scan(&g.rowID, &g.uuid); err == nil {
			sessions = append(sessions, g)
		}
	}
	rows.Close()

	if len(sessions) == 0 {
		return 0
	}
	if s.guacamoleClient == nil {
		warn("terminate_guac_sessions",
			errGuacNotConfigured)
		return 0
	}

	killed := 0
	for _, g := range sessions {
		if err := s.cutGuacSessionRow(ctx, orgID, g.rowID, g.uuid); err != nil {
			warn("terminate_guac_session", err)
			continue
		}
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE guacamole_sessions SET status = 'terminated', ended_at = NOW()
			  WHERE id = $1 AND org_id = $2 AND status = 'active'`, g.rowID, orgID); err != nil {
			warn("mark_guac_session", err)
			continue
		}
		killed++
	}
	return killed
}

var errGuacNotConfigured = &accessMapError{"guacamole not configured; active privileged sessions were not terminated"}

var errPamBrokerNotConfigured = &accessMapError{"PAM broker not configured; active PAM entry sessions were not terminated"}

// cutGuacSessionRow ends, on the broker, what a guacamole_sessions row stands
// for. A route launch records no active-session id, so the row's connection is
// cut: the user's own broker account's sessions on it where they run under
// one, and every session on it under the shared account.
func (s *Service) cutGuacSessionRow(ctx context.Context, orgID, rowID, activeID string) error {
	gc := s.guacamoleClient
	if activeID != "" {
		return gc.TerminateSession(ctx, activeID)
	}
	var connID, guacUser string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT c.guacamole_connection_id, COALESCE(u.guac_username, '')
		  FROM guacamole_sessions gs
		  JOIN guacamole_connections c ON c.id = gs.connection_id AND c.org_id = gs.org_id
		  LEFT JOIN guacamole_users u ON u.user_id = gs.user_id AND u.org_id = gs.org_id AND u.broker = $3
		 WHERE gs.id = $1 AND gs.org_id = $2`, rowID, orgID, gc.component).Scan(&connID, &guacUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // its connection is gone, and its sessions with it
	}
	if err != nil {
		return err
	}
	active, err := gc.ListActiveSessions(ctx)
	if err != nil {
		return err
	}
	for _, a := range active {
		if a.ConnectionIdentifier != connID || (gc.perUserIdentities && guacUser != "" && a.Username != guacUser) {
			continue
		}
		if err := gc.TerminateSession(ctx, a.Identifier); err != nil {
			return err
		}
	}
	return nil
}

// endUserPamEntrySessions ends the user's live PAM entry sessions: the ones
// launched from a PAM entry (pam_entry_sessions), as opposed to the
// route-based Guacamole sessions terminateUserGuacSessions handles. A ledger
// row is marked ended only once the broker no longer serves the session, the
// same honesty contract as the Guacamole path: the DB never claims a
// termination that did not happen.
//
// A row records the Guacamole connection it launched, not the active session
// id, so the broker's active sessions are listed and matched on that
// connection. With per-user broker identities on, the match is exact: the
// session's Guacamole username is this user's. Without them every session on
// the broker runs as the shared broker account, so every live session on that
// entry's connection is cut, and a warning says another user's session on the
// same entry may have gone with it. So are the connections of the sessions
// that ended in the last day. An emergency control that cannot tell
// whose shell it is looking at cuts the shell rather than leaving it open.
//
// Each session it ends is published as pam.session.ended with reason, and
// actorID when someone asked for it.
func (s *Service) endUserPamEntrySessions(ctx context.Context, orgID, userID, reason, actorID string, warn func(string, error)) int {
	rows, err := s.db.Pool.Query(ctx,
		`SELECT s.id, COALESCE(s.guac_connection_id, ''), COALESCE(s.guac_username, ''), COALESCE(s.broker, e.reach_mode, '')
		   FROM pam_entry_sessions s
		   JOIN pam_entries e ON e.id = s.entry_id AND e.org_id = s.org_id
		  WHERE s.user_id = $1 AND s.org_id = $2 AND s.status = 'active'`, userID, orgID)
	if err != nil {
		warn("list_pam_entry_sessions", err)
		return 0
	}
	ended := s.endPamEntrySessionRows(ctx, orgID, scanPamSessionRows(rows), warn)
	for _, id := range ended {
		s.pamSessionEnded(orgID, id, reason, actorID)
	}
	// The lifecycle sweep comes back every tick for a row it cannot end; what
	// it cuts beside another user's session it cuts once.
	if reason == sessionEndKillSwitch || len(ended) > 0 {
		recent, err := s.recentlyEndedPamRows(ctx, orgID, userID, "")
		if err != nil {
			warn("list_ended_pam_entry_sessions", err)
		}
		s.endPamEntrySessionRows(ctx, orgID, recent, warn)
	}
	return len(ended)
}

// endLivePamSessionsOfEntry ends an entry's live sessions before a change that
// would lose track of them: its deletion, or a move to the other broker
// (brokeredOnly, which leaves the browser terminal's). It answers 502 and
// reports false when one could not be ended.
func (s *Service) endLivePamSessionsOfEntry(c *gin.Context, orgID, entryID string, brokeredOnly bool) bool {
	ctx := c.Request.Context()
	rows, err := s.db.Pool.Query(ctx, `
		SELECT s.id, COALESCE(s.guac_connection_id, ''), COALESCE(s.guac_username, ''), COALESCE(s.broker, e.reach_mode, '')
		  FROM pam_entry_sessions s
		  JOIN pam_entries e ON e.id = s.entry_id AND e.org_id = s.org_id
		 WHERE s.entry_id::text = $1 AND s.org_id = $2 AND s.status = 'active'
		   AND (NOT $3 OR COALESCE(s.guac_connection_id, '') <> '')`, entryID, orgID, brokeredOnly)
	if err != nil {
		s.logger.Error("listing an entry's live sessions failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list the entry's live sessions"})
		return false
	}
	warn := func(step string, err error) {
		s.logger.Warn("ending an entry's live sessions", zap.String("step", step),
			zap.String("entry_id", logsafe.Clean(entryID)), zap.Error(err))
	}
	var live, noBroker []pamSessionRow
	for _, g := range scanPamSessionRows(rows) {
		if g.connID == "" || s.brokerFor(g.reach) != nil {
			live = append(live, g)
		} else {
			noBroker = append(noBroker, g)
		}
	}
	ended := s.endPamEntrySessionRows(ctx, orgID, live, warn)
	for _, id := range ended {
		s.logAuditEvent(c, "pam.session_ended", id, "pam_entry_session", map[string]interface{}{
			"session_id": id, "entry_id": entryID, "reason": sessionEndRequested,
		})
		s.pamSessionEnded(orgID, id, sessionEndRequested, c.GetString("user_id"))
	}
	failed := len(ended) != len(live)
	if !failed && !brokeredOnly {
		// The ended rows go with the entry too, and with them what the sweep
		// needs to cut a connection opened after its session ended.
		recent, err := s.recentlyEndedPamRows(ctx, orgID, "", entryID)
		if err != nil {
			warn("list_ended_pam_entry_sessions", err)
		}
		failed = err != nil || len(s.endPamEntrySessionRows(ctx, orgID, recent, warn)) != len(recent)
	}
	// No broker is configured to ask, and trying again would not change that.
	for i := 0; i < len(noBroker) && !failed; i++ {
		failed = !s.endPamRowWithoutCut(ctx, orgID, noBroker[i].rowID, sessionEndNoBroker, c.GetString("user_id"))
	}
	if failed {
		c.JSON(http.StatusBadGateway, gin.H{"error": "a live session on this entry could not be ended, so nothing was changed; try again",
			"code": "session_not_ended"})
		return false
	}
	return true
}

// recentlyEndedPamWindow is how far back a connection of an ended session is
// looked at for what was opened on it since.
const recentlyEndedPamWindow = 24 * time.Hour

// recentlyEndedPamRows reads the connections of a user's or an entry's ended
// sessions, as rows with no id: a connect URL outlives the session it was
// issued for. Those of a broker that is not configured are left out.
func (s *Service) recentlyEndedPamRows(ctx context.Context, orgID, userID, entryID string) ([]pamSessionRow, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT DISTINCT '', s.guac_connection_id, COALESCE(s.guac_username, ''), COALESCE(s.broker, e.reach_mode, '')
		  FROM pam_entry_sessions s
		  JOIN pam_entries e ON e.id = s.entry_id AND e.org_id = s.org_id
		 WHERE (s.user_id::text = $1 OR s.entry_id::text = $2) AND s.org_id = $3 AND s.status <> 'active'
		   AND COALESCE(s.guac_connection_id, '') <> ''
		   AND s.ended_at > NOW() - make_interval(secs => $4)`, userID, entryID, orgID, recentlyEndedPamWindow.Seconds())
	if err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(scanPamSessionRows(rows), func(g pamSessionRow) bool { return s.brokerFor(g.reach) == nil })
	return out, rows.Err()
}

// pamSessionRow is one live pam_entry_sessions row, with what the broker needs
// to find the session it launched.
type pamSessionRow struct{ rowID, connID, guacUser, reach string }

// scanPamSessionRows reads (id, connection, guac user, reach mode) rows and
// closes them.
func scanPamSessionRows(rows pgx.Rows) []pamSessionRow {
	defer rows.Close()
	var sessions []pamSessionRow
	for rows.Next() {
		var g pamSessionRow
		if err := rows.Scan(&g.rowID, &g.connID, &g.guacUser, &g.reach); err == nil {
			sessions = append(sessions, g)
		}
	}
	return sessions
}

// endPamEntrySessionRows ends the given live sessions of one organization on
// their broker and marks each row ended once the broker no longer serves it.
// It returns the rows it marked ended. A row with no broker connection (a
// browser terminal, a website launch) is marked ended directly, and the
// terminal's own watcher closes it (ws_connect.go). A row with no id stands for
// a connection to cut, and is returned as it is.
//
// The other sessions of its broker account on the connection are cut with it and
// end too: the user's own, or under the shared account anyone's (pam_tunnel.go).
func (s *Service) endPamEntrySessionRows(ctx context.Context, orgID string, sessions []pamSessionRow, warn func(string, error)) []string {
	return s.cutPamEntrySessionRows(ctx, orgID, "ended", sessions, warn)
}

// cutPamEntrySessionRows is endPamEntrySessionRows marking the rows with status.
func (s *Service) cutPamEntrySessionRows(ctx context.Context, orgID, status string, sessions []pamSessionRow, warn func(string, error)) []string {
	if len(sessions) == 0 {
		return nil
	}

	// The grants go first, so nothing reconnects between the listing and the
	// cut. A row whose grant stays is cut all the same and left active.
	granted := map[pamSessionRow]bool{}
	ending := map[string]bool{}
	for _, g := range sessions {
		ending[g.rowID] = true
		if broker := s.brokerFor(g.reach); g.connID != "" && g.guacUser != "" && broker != nil && broker.perUserIdentities {
			if err := broker.revokeConnectionRead(ctx, g.guacUser, g.connID); err != nil {
				warn("revoke_pam_connection_read", err)
				granted[g] = true
			}
		}
	}

	// One listing per broker, however many sessions ride it.
	type listing struct {
		active []GuacActiveSession
		err    error
	}
	listings := map[*GuacamoleClient]*listing{}
	activeOn := func(broker *GuacamoleClient) ([]GuacActiveSession, error) {
		if l, ok := listings[broker]; ok {
			return l.active, l.err
		}
		active, err := broker.ListActiveSessions(ctx)
		listings[broker] = &listing{active: active, err: err}
		return active, err
	}

	var ended []string
	brokerMissing := false
	for _, g := range sessions {
		if g.connID != "" {
			broker := s.brokerFor(g.reach)
			if broker == nil {
				brokerMissing = true
				continue
			}
			active, err := activeOn(broker)
			if err != nil {
				warn("list_pam_broker_sessions", err)
				continue
			}
			ledger, together, err := s.pamRowsBeside(ctx, orgID, g, ending)
			if err != nil {
				warn("list_pam_entry_sessions", err)
				continue
			}
			cut, shared := true, g.guacUser == "" && len(together) > 0
			for _, a := range active {
				if pamTunnelEndedBy(a, ledger, broker.username, true) == nil {
					continue
				}
				if err := broker.TerminateSession(ctx, a.Identifier); err != nil {
					warn("terminate_pam_entry_session", err)
					cut = false
					continue
				}
				shared = shared || g.guacUser == ""
			}
			if shared {
				warn("terminate_pam_entry_session", &accessMapError{
					"the broker runs every session as one shared account, so every live session on the entry's connection " + g.connID + " was cut, another user's included"})
			}
			if !cut || granted[g] {
				continue
			}
			for _, r := range together {
				cut = s.endPamRowWithoutCut(ctx, r.orgID, r.id, sessionEndSharedCut, "") && cut
			}
			if !cut {
				continue
			}
		}
		if g.rowID != "" {
			tag, err := s.db.Pool.Exec(ctx,
				`UPDATE pam_entry_sessions SET status = $3, ended_at = NOW()
				  WHERE id = $1 AND org_id = $2 AND status = 'active'`, g.rowID, orgID, status)
			if err != nil {
				warn("mark_pam_entry_session", err)
				continue
			}
			if tag.RowsAffected() == 0 {
				continue // ended by someone else since it was read
			}
		}
		ended = append(ended, g.rowID)
	}
	if brokerMissing {
		warn("terminate_pam_entry_sessions", errPamBrokerNotConfigured)
	}
	return ended
}

// TerminateIdentitySessions deletes all edge sessions and API sessions the
// controller holds for one Ziti identity, severing live circuits and forcing
// re-authentication. Returns the number of each terminated.
func (zm *ZitiManager) TerminateIdentitySessions(ctx context.Context, identityZitiID string) (edgeTerminated, apiTerminated int, err error) {
	edgeTerminated = zm.terminateSessionsAt(ctx, "/edge/management/v1/sessions", identityZitiID)
	apiTerminated = zm.terminateSessionsAt(ctx, "/edge/management/v1/api-sessions", identityZitiID)
	return edgeTerminated, apiTerminated, nil
}

// terminateSessionsAt lists a controller session collection and deletes every
// entry belonging to the given identity. Matching is done client-side (the
// payload may carry identity as an embedded object or a flat identityId),
// mirroring handleBatchDeleteZitiSessions.
func (zm *ZitiManager) terminateSessionsAt(ctx context.Context, collection, identityZitiID string) int {
	respData, statusCode, err := zm.MgmtRequest("GET", collection+"?limit=500", nil)
	if err != nil || statusCode != http.StatusOK {
		zm.logger.Warn("kill-switch: session list failed",
			zap.String("collection", collection), zap.Int("status", statusCode), zap.Error(err))
		return 0
	}

	var resp struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(respData, &resp); err != nil {
		return 0
	}

	terminated := 0
	for _, raw := range resp.Data {
		var entry struct {
			ID         string          `json:"id"`
			Identity   json.RawMessage `json:"identity,omitempty"`
			IdentityID string          `json:"identityId,omitempty"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}
		matched := entry.IdentityID
		if matched == "" && len(entry.Identity) > 0 {
			var ident struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(entry.Identity, &ident) == nil {
				matched = ident.ID
			}
		}
		if matched != identityZitiID {
			continue
		}
		_, sc, delErr := zm.MgmtRequest("DELETE", collection+"/"+entry.ID, nil)
		if delErr == nil && (sc == http.StatusOK || sc == http.StatusNoContent) {
			terminated++
		}
	}
	return terminated
}

// suspendUserDevices suspends every active agent the user enrolled, untrusts
// its known device and re-syncs its identity, which then carries the device's
// own markers and nothing of the user's (DeviceAttributes). Returns how many.
func (s *Service) suspendUserDevices(ctx context.Context, zm *ZitiManager, orgID, userID string, warn func(string, error)) int {
	rows, err := s.db.Pool.Query(ctx, `
		UPDATE enrolled_agents SET status = 'suspended'
		 WHERE enrolled_by_user_id = $1 AND org_id = $2 AND status = 'active'
		RETURNING agent_id, COALESCE(known_device_id::text, '')`, userID, orgID)
	if err != nil {
		warn("suspend_devices", err)
		return 0
	}
	type dev struct{ agentID, knownDeviceID string }
	var devs []dev
	for rows.Next() {
		var d dev
		if rows.Scan(&d.agentID, &d.knownDeviceID) == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()
	for _, d := range devs {
		if d.knownDeviceID != "" {
			if _, err := s.db.Pool.Exec(ctx,
				`UPDATE known_devices SET trusted = false WHERE id = $1 AND org_id = $2`, d.knownDeviceID, orgID); err != nil {
				warn("untrust_known_device", err)
			}
		}
		if zm != nil {
			if err := zm.SyncDeviceIdentity(ctx, d.agentID); err != nil {
				warn("sync_device_identity", err)
			}
		}
	}
	return len(devs)
}

// quarantineUserDevices suspends the user's devices so that only an
// administrator brings them back: their overlay identities lose what lets them
// dial and their open circuits are cut. Nothing is deleted.
func (s *Service) quarantineUserDevices(ctx context.Context, orgID, userID string, res *KillSwitchResult) int {
	warn := func(step string, err error) {
		s.logger.Warn("kill-switch: step failed", zap.String("step", step),
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		res.Warnings = append(res.Warnings, step+": "+err.Error())
	}
	rows, err := s.db.Pool.Query(ctx, `
		UPDATE enrolled_agents SET status = 'suspended', quarantined_at = NOW()
		 WHERE enrolled_by_user_id = $1 AND org_id = $2 AND status IN ('active', 'suspended', 'pending')
		RETURNING agent_id, COALESCE(known_device_id::text, '')`, userID, orgID)
	if err != nil {
		warn("quarantine_devices", err)
		return 0
	}
	type dev struct{ AgentID, KnownDeviceID string }
	devs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[dev])
	if err != nil {
		warn("quarantine_devices", err)
	}
	zm := s.ziti()
	if zm == nil && len(devs) > 0 {
		res.Warnings = append(res.Warnings,
			"quarantine_devices: ziti controller not connected; the devices lose their overlay access on the next sync")
	}
	for _, d := range devs {
		if d.KnownDeviceID != "" {
			if _, err := s.db.Pool.Exec(ctx,
				`UPDATE known_devices SET trusted = false WHERE id = $1 AND org_id = $2`, d.KnownDeviceID, orgID); err != nil {
				warn("untrust_known_device", err)
			}
		}
		if zm != nil {
			if err := zm.SyncDeviceIdentity(ctx, d.AgentID); err != nil {
				warn("sync_device_identity", err)
			}
			zm.SeverDeviceCircuits(ctx, d.AgentID)
		}
	}
	return len(devs)
}
