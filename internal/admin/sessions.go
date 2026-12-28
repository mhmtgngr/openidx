package admin

import (
	"context"
	"errors"
	"fmt"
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

// scrubLogValue strips CR/LF so a request-supplied value cannot forge extra
// log lines. ReplaceAll on "\n"/"\r" is the sanitizer shape CodeQL's
// go/log-injection query recognizes, so flows through this helper are provably
// cut. Mirrors the helper of the same name in internal/identity,
// internal/access and internal/provisioning.

// revokedSessionMarkerTTL is how long a revoked-session marker lives in
// Redis. Same reasoning as the identity service's deprovision path: the
// marker must outlast the longest refresh-token lifetime so in-flight
// refresh tokens keep failing the oauth-service's revoked-session check
// until they expire on their own.
const revokedSessionMarkerTTL = 30 * 24 * time.Hour

// publishSessionRevocations writes the revoked_session:<id> markers for
// sessions whose refresh tokens the caller has already revoked in the
// database. The oauth-service's refresh grant reads the token's own row, this
// marker and the session's row. The row revocation is what holds with Redis
// down or restarted; the marker is the fast first check. Returns
// one warning per marker that could not be published; callers surface them
// instead of reporting a clean revoke.
func (s *Service) publishSessionRevocations(ctx context.Context, sessionIDs []string) []string {
	if len(sessionIDs) == 0 {
		return nil
	}
	if s.redis == nil || s.redis.Client == nil {
		s.logger.Warn("session revocation markers not published: redis unavailable",
			zap.Int("sessions", len(sessionIDs)))
		return []string{"revocation markers not published (redis unavailable); the sessions' refresh tokens are revoked in the database"}
	}
	var warnings []string
	for _, id := range sessionIDs {
		if err := s.redis.RevocationDB().Set(ctx, "revoked_session:"+id, "1", revokedSessionMarkerTTL).Err(); err != nil {
			s.logger.Warn("failed to publish revoked-session marker",
				zap.String("session_id", logsafe.Clean(id)), zap.Error(err))
			warnings = append(warnings, "revocation marker not published for session "+id+"; its refresh tokens are revoked in the database")
			continue
		}
		revocation.SignalSessionEnded(ctx, s.redis.RevocationDB(), id)
	}
	return warnings
}

// cutAllOfUser writes the per-user revocation mark for a user of orgID. It
// stops the access tokens they hold, and ends their application sessions and
// open connections, those that carry no login session id among them. A user of
// another organization is not marked. Returns a warning when the mark could not
// be written.
func (s *Service) cutAllOfUser(ctx context.Context, orgID, userID string) []string {
	const warning = "the user's revocation mark was not written, so access tokens and application sessions they hold may keep working; try again"
	var member bool
	err := s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE id::text = $1 AND org_id = $2)`, userID, orgID).Scan(&member)
	if err == nil && !member {
		return nil
	}
	if err == nil {
		if s.redis == nil {
			err = errors.New("no redis client")
		} else {
			err = revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID)
		}
	}
	if err != nil {
		s.logger.Error("the user's sessions are revoked, but their revocation mark was not written",
			logsafe.String("user_id", userID), zap.Error(err))
		return []string{warning}
	}
	return nil
}

// AdminSession represents an active or historical session for admin viewing
type AdminSession struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	ClientID     string     `json:"client_id"`
	IPAddress    *string    `json:"ip_address,omitempty"`
	UserAgent    *string    `json:"user_agent,omitempty"`
	DeviceName   *string    `json:"device_name,omitempty"`
	Location     *string    `json:"location,omitempty"`
	DeviceType   *string    `json:"device_type,omitempty"`
	StartedAt    time.Time  `json:"started_at"`
	LastSeenAt   time.Time  `json:"last_seen_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Revoked      bool       `json:"revoked"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason *string    `json:"revoke_reason,omitempty"`
}

// handleListAllSessions lists all sessions with optional filtering
func (s *Service) handleListAllSessions(c *gin.Context) {
	userID := c.Query("user_id")
	activeOnly := c.DefaultQuery("active_only", "true") == "true"

	limit := 20
	offset := 0
	if l := c.Query("limit"); l != "" {
		fmt.Sscanf(l, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	if o := c.Query("offset"); o != "" {
		fmt.Sscanf(o, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}

	ctx := c.Request.Context()

	baseQuery := `SELECT s.id, s.user_id, u.username, u.email, s.client_id,
		s.ip_address, s.user_agent, s.device_name, s.location, s.device_type,
		s.started_at, s.last_seen_at, s.expires_at,
		COALESCE(s.revoked, false), s.revoked_at, s.revoke_reason
		FROM sessions s JOIN users u ON s.user_id = u.id`
	countQuery := `SELECT COUNT(*) FROM sessions s JOIN users u ON s.user_id = u.id`

	conditions := []string{}
	args := []interface{}{}
	argIdx := 1

	if activeOnly {
		conditions = append(conditions, "s.expires_at > NOW() AND (s.revoked IS NULL OR s.revoked = false)")
	}
	if userID != "" {
		conditions = append(conditions, fmt.Sprintf("s.user_id = $%d", argIdx))
		args = append(args, userID)
		argIdx++
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = " WHERE "
		for i, cond := range conditions {
			if i > 0 {
				whereClause += " AND "
			}
			whereClause += cond
		}
	}

	var total int
	err := s.db.Pool.QueryRow(ctx, countQuery+whereClause, args...).Scan(&total)
	if err != nil {
		s.logger.Error("Failed to count sessions", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to count sessions"})
		return
	}

	finalQuery := baseQuery + whereClause + " ORDER BY s.last_seen_at DESC"
	paginatedArgs := append([]interface{}{}, args...)
	finalQuery += fmt.Sprintf(" LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	paginatedArgs = append(paginatedArgs, limit, offset)

	rows, err := s.db.Pool.Query(ctx, finalQuery, paginatedArgs...)
	if err != nil {
		s.logger.Error("Failed to query sessions", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to query sessions"})
		return
	}
	defer rows.Close()

	sessions := []AdminSession{}
	for rows.Next() {
		var sess AdminSession
		if err := rows.Scan(
			&sess.ID, &sess.UserID, &sess.Username, &sess.Email, &sess.ClientID,
			&sess.IPAddress, &sess.UserAgent, &sess.DeviceName, &sess.Location, &sess.DeviceType,
			&sess.StartedAt, &sess.LastSeenAt, &sess.ExpiresAt,
			&sess.Revoked, &sess.RevokedAt, &sess.RevokeReason,
		); err != nil {
			s.logger.Error("Failed to scan session row", zap.Error(err))
			continue
		}
		sessions = append(sessions, sess)
	}

	c.Header("X-Total-Count", fmt.Sprintf("%d", total))
	c.JSON(http.StatusOK, gin.H{
		"sessions": sessions,
		"total":    total,
	})
}

// handleAdminRevokeSession revokes a single session by ID
func (s *Service) handleAdminRevokeSession(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	sessionID := c.Param("id")
	ctx := c.Request.Context()

	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)

	adminUserID, _ := c.Get("user_id")
	adminID, ok := adminUserID.(string)
	if !ok || adminID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// The relying parties this session reached are told through
	// backchannel_logout_pending (internal/common/sessionend), captured
	// before the row is revoked.
	if err := sessionend.ForSession(ctx, s.db.Pool, org.ID, sessionID); err != nil {
		s.logger.Error("revoking a session whose relying parties will not be told", zap.Error(err), zap.String("session_id", logsafe.Clean(sessionID)))
	}
	// What the session can still mint ends first, in the database. The
	// refresh grant used to read only the token's own row and the marker, not
	// the row updated below, and the marker alone left the session refreshing
	// whenever Redis was down or came back empty. If the tokens cannot be
	// revoked, the session is not reported revoked.
	if _, err := sessionend.RevokeRefreshTokens(ctx, s.db.Pool, org.ID, []string{sessionID}); err != nil {
		s.logger.Error("Failed to revoke the session's refresh tokens", zap.Error(err), zap.String("session_id", logsafe.Clean(sessionID)))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke session"})
		return
	}
	result, err := s.db.Pool.Exec(ctx, `
		UPDATE sessions SET revoked = true, revoked_at = NOW(), revoked_by = $1, revoke_reason = $2
		WHERE id = $3 AND org_id = $4
	`, adminID, body.Reason, sessionID, org.ID)
	if err != nil {
		s.logger.Error("Failed to revoke session", zap.Error(err), zap.String("session_id", logsafe.Clean(sessionID)))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke session"})
		return
	}

	if result.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Session not found"})
		return
	}

	warnings := s.publishSessionRevocations(ctx, []string{sessionID})

	s.logger.Info("Session revoked by admin", zap.String("session_id", logsafe.Clean(sessionID)), zap.String("admin_id", adminID))
	resp := gin.H{"message": "Session revoked successfully"}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	c.JSON(http.StatusOK, resp)
}

// handleAdminRevokeAllSessions signs everyone in the organization out, the
// caller included: every session, refresh token and access token. It answers
// once it knows whom it concerns and does the work after, person by person,
// because a large organization takes longer than a request may.
func (s *Service) handleAdminRevokeAllSessions(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	var body struct {
		Reason  string `json:"reason"`
		Confirm bool   `json:"confirm"`
	}
	_ = c.ShouldBindJSON(&body)
	if !body.Confirm {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this signs everyone out; send confirm: true"})
		return
	}
	adminID := c.GetString("user_id")
	if adminID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	ctx := orgctx.Detached(c.Request.Context())
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	// The caller comes last, so that a failure before is still theirs to see.
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id FROM (
			SELECT user_id::text AS id FROM sessions WHERE org_id = $1 AND (revoked IS NULL OR revoked = false)
			UNION
			SELECT user_id::text FROM oauth_refresh_tokens
			 WHERE org_id = $1 AND user_id IS NOT NULL AND revoked_at IS NULL AND expires_at > NOW()
		) u ORDER BY id = $2, id`, org.ID, adminID)
	var users []string
	if err == nil {
		users, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		s.logger.Error("could not list whom to sign out", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to end the sessions"})
		return
	}
	s.logger.Warn("ending every session of the organization", zap.String("org_id", org.ID),
		zap.String("admin_id", adminID), zap.Int("users", len(users)), logsafe.String("reason", body.Reason))
	go func() {
		failed := 0
		for _, id := range users {
			if err := sessionend.EndUser(ctx, s.db.Pool, org.ID, id); err != nil {
				failed++
				s.logger.Error("a user's sessions were not all ended", zap.String("user_id", id), zap.Error(err))
			}
			if len(s.cutAllOfUser(ctx, org.ID, id)) > 0 {
				failed++
			}
		}
		s.logger.Warn("every session of the organization was ended", zap.String("org_id", org.ID),
			zap.Int("users", len(users)), zap.Int("failures", failed))
	}()
	c.JSON(http.StatusAccepted, gin.H{"message": "Everyone is being signed out", "users": len(users)})
}

// handleAdminRevokeAllUserSessions revokes all active sessions for a user
func (s *Service) handleAdminRevokeAllUserSessions(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	userID := c.Param("id")
	ctx := c.Request.Context()

	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)

	adminUserID, _ := c.Get("user_id")
	adminID, ok := adminUserID.(string)
	if !ok || adminID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Captured before the rows are revoked; see handleAdminRevokeSession.
	if err := sessionend.ForUser(ctx, s.db.Pool, org.ID, userID); err != nil {
		s.logger.Error("revoking sessions whose relying parties will not be told", zap.Error(err), zap.String("user_id", logsafe.Clean(userID)))
	}
	// Every refresh token the user holds ends first, in the database: those
	// bound to the sessions below, those bound to sessions that ended
	// earlier, and those bound to none, which the device authorization grant
	// issues. See handleAdminRevokeSession for why the rows below and the
	// markers are not enough.
	if _, err := sessionend.RevokeUserRefreshTokens(ctx, s.db.Pool, org.ID, userID, ""); err != nil {
		s.logger.Error("Failed to revoke the user's refresh tokens", zap.Error(err), zap.String("user_id", logsafe.Clean(userID)))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke user sessions"})
		return
	}
	rows, err := s.db.Pool.Query(ctx, `
		UPDATE sessions SET revoked = true, revoked_at = NOW(), revoked_by = $1, revoke_reason = $2
		WHERE user_id = $3 AND (revoked IS NULL OR revoked = false) AND org_id = $4
		RETURNING id
	`, adminID, body.Reason, userID, org.ID)
	if err != nil {
		s.logger.Error("Failed to revoke user sessions", zap.Error(err), zap.String("user_id", logsafe.Clean(userID)))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke user sessions"})
		return
	}
	var sessionIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			sessionIDs = append(sessionIDs, id)
		}
	}
	rowsErr := rows.Err()
	rows.Close()

	warnings := s.publishSessionRevocations(ctx, sessionIDs)
	warnings = append(warnings, s.cutAllOfUser(ctx, org.ID, userID)...)
	if rowsErr != nil {
		// The UPDATE itself committed; what failed is reading back the ids, so
		// some markers may be missing. Say so rather than reporting clean.
		s.logger.Warn("revoked-session id read-back incomplete", zap.Error(rowsErr), zap.String("user_id", logsafe.Clean(userID)))
		warnings = append(warnings, "some revoked sessions could not be read back, so not every revocation marker was published; the user's refresh tokens are revoked in the database")
	}

	count := int64(len(sessionIDs))
	s.logger.Info("All user sessions revoked by admin",
		zap.String("user_id", logsafe.Clean(userID)),
		zap.String("admin_id", adminID),
		zap.Int64("count", count),
	)
	resp := gin.H{
		"message": "User sessions revoked successfully",
		"count":   count,
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	c.JSON(http.StatusOK, resp)
}

// handleListSecurityAlerts lists security alerts (delegates to SecurityService)
func (s *Service) handleListSecurityAlerts(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	status := c.Query("status")
	severity := c.Query("severity")
	alertType := c.Query("alert_type")

	limit := 20
	offset := 0
	if l := c.Query("limit"); l != "" {
		fmt.Sscanf(l, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	if o := c.Query("offset"); o != "" {
		fmt.Sscanf(o, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}

	alerts, total, err := s.securityService.ListSecurityAlerts(c.Request.Context(), status, severity, alertType, limit, offset)
	if err != nil {
		s.logger.Error("Failed to list security alerts", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list security alerts"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"alerts": alerts,
		"total":  total,
	})
}

// handleGetSecurityAlert gets a single security alert
func (s *Service) handleGetSecurityAlert(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	alert, err := s.securityService.GetSecurityAlert(c.Request.Context(), c.Param("id"))
	if err != nil {
		if err.Error() == "security alert not found" {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("Failed to get security alert", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get security alert"})
		return
	}

	c.JSON(http.StatusOK, alert)
}

// handleUpdateAlertStatus updates the status of a security alert
func (s *Service) handleUpdateAlertStatus(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	adminUserID, _ := c.Get("user_id")
	adminID, ok := adminUserID.(string)
	if !ok || adminID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	if err := s.securityService.UpdateAlertStatus(c.Request.Context(), c.Param("id"), body.Status, adminID); err != nil {
		s.logger.Error("Failed to update alert status", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update alert status"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Alert status updated"})
}

// handleListIPThreats lists IP threat entries
func (s *Service) handleListIPThreats(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	limit := 50
	offset := 0
	if l := c.Query("limit"); l != "" {
		fmt.Sscanf(l, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	if o := c.Query("offset"); o != "" {
		fmt.Sscanf(o, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}

	entries, total, err := s.securityService.ListIPThreats(c.Request.Context(), limit, offset)
	if err != nil {
		s.logger.Error("Failed to list IP threats", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list IP threats"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"threats": entries,
		"total":   total,
	})
}

// handleAddIPThreat adds an IP address to the threat list
func (s *Service) handleAddIPThreat(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	var body struct {
		IPAddress  string `json:"ip_address"`
		ThreatType string `json:"threat_type"`
		Reason     string `json:"reason"`
		Permanent  bool   `json:"permanent"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if body.IPAddress == "" || body.ThreatType == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ip_address and threat_type are required"})
		return
	}

	var blockedUntil *time.Time
	if !body.Permanent {
		t := time.Now().Add(24 * time.Hour)
		blockedUntil = &t
	}

	if err := s.securityService.AddToThreatList(c.Request.Context(), body.IPAddress, body.ThreatType, body.Reason, body.Permanent, blockedUntil); err != nil {
		s.logger.Error("Failed to add IP threat", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add IP threat"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"message": "IP address added to threat list"})
}

// handleRemoveIPThreat removes an IP threat entry
func (s *Service) handleRemoveIPThreat(c *gin.Context) {
	if s.securityService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Security service not available"})
		return
	}

	if err := s.securityService.RemoveFromThreatList(c.Request.Context(), c.Param("id")); err != nil {
		s.logger.Error("Failed to remove IP threat", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to remove IP threat"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "IP threat removed"})
}

// handleRotateServiceAccountKey revokes a service account's keys and answers
// with one that replaces them.
func (s *Service) handleRotateServiceAccountKey(c *gin.Context) {
	saID := c.Param("id")

	if s.apiKeyService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "API key service not available"})
		return
	}

	plaintext, newKey, err := s.apiKeyService.RotateServiceAccountKey(c.Request.Context(), saID)
	if err != nil {
		s.logger.Error("Failed to rotate the service account's key", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to rotate the key"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":   "Service account key rotated",
		"key":       newKey,
		"plaintext": plaintext,
	})
}
