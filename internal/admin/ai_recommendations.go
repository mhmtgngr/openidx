package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/notifications"
)

// Every handler here is tenant-scoped. ai_recommendations and
// recommendation_history had no org_id until migration v138; the generator
// was already org-aware (it seeds from org-scoped queries) but the read/act
// side addressed rows by bare id, so any tenant admin could list, accept,
// dismiss and "apply" every other tenant's recommendations. Each query now
// carries the org as an explicit predicate; the FORCE-RLS policy v138 added
// is the belt underneath.

// Recommendation represents an AI-generated access recommendation
type Recommendation struct {
	ID                 string          `json:"id"`
	RecommendationType string          `json:"recommendation_type"`
	Category           string          `json:"category"`
	Title              string          `json:"title"`
	Description        string          `json:"description"`
	Impact             string          `json:"impact"`
	Effort             string          `json:"effort"`
	AffectedEntities   json.RawMessage `json:"affected_entities"`
	SuggestedAction    json.RawMessage `json:"suggested_action"`
	SupportingData     json.RawMessage `json:"supporting_data"`
	Status             string          `json:"status"`
	DismissedReason    string          `json:"dismissed_reason,omitempty"`
	AppliedAt          *time.Time      `json:"applied_at,omitempty"`
	AppliedBy          *string         `json:"applied_by,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// --- Handlers ---

func (s *Service) handleListRecommendations(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	category := c.DefaultQuery("category", "")
	impact := c.DefaultQuery("impact", "")
	status := c.DefaultQuery("status", "pending")

	query := `SELECT id, recommendation_type, category, title, description, impact, effort,
		affected_entities, suggested_action, supporting_data, status,
		COALESCE(dismissed_reason, ''), applied_at, applied_by, created_at, updated_at
		FROM ai_recommendations WHERE org_id = $1`
	args := []interface{}{org.ID}
	argIdx := 2

	if status != "" {
		query += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, status)
		argIdx++
	}
	if category != "" {
		query += fmt.Sprintf(" AND category = $%d", argIdx)
		args = append(args, category)
		argIdx++
	}
	if impact != "" {
		query += fmt.Sprintf(" AND impact = $%d", argIdx)
		args = append(args, impact)
	}
	query += " ORDER BY CASE impact WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, created_at DESC LIMIT 100"

	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		s.logger.Error("failed to list recommendations", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list recommendations"})
		return
	}
	defer rows.Close()

	recs := []Recommendation{}
	for rows.Next() {
		var r Recommendation
		rows.Scan(&r.ID, &r.RecommendationType, &r.Category, &r.Title, &r.Description,
			&r.Impact, &r.Effort, &r.AffectedEntities, &r.SuggestedAction, &r.SupportingData,
			&r.Status, &r.DismissedReason, &r.AppliedAt, &r.AppliedBy, &r.CreatedAt, &r.UpdatedAt)
		recs = append(recs, r)
	}

	c.JSON(http.StatusOK, gin.H{"data": recs, "total": len(recs)})
}

func (s *Service) handleGetRecommendation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")

	var r Recommendation
	err := s.db.Pool.QueryRow(ctx, `
		SELECT id, recommendation_type, category, title, description, impact, effort,
			affected_entities, suggested_action, supporting_data, status,
			COALESCE(dismissed_reason, ''), applied_at, applied_by, created_at, updated_at
		FROM ai_recommendations WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(&r.ID, &r.RecommendationType, &r.Category, &r.Title, &r.Description,
		&r.Impact, &r.Effort, &r.AffectedEntities, &r.SuggestedAction, &r.SupportingData,
		&r.Status, &r.DismissedReason, &r.AppliedAt, &r.AppliedBy, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "recommendation not found"})
		return
	}

	// Fetch history
	histRows, err := s.db.Pool.Query(ctx, `
		SELECT id, previous_status, new_status, changed_by, COALESCE(reason, ''), created_at
		FROM recommendation_history WHERE recommendation_id = $1 AND org_id = $2 ORDER BY created_at DESC`, id, org.ID)
	history := []map[string]interface{}{}
	if err == nil {
		defer histRows.Close()
		for histRows.Next() {
			var hID, newStatus, reason string
			var prevStatus *string
			var changedBy *string
			var createdAt time.Time
			histRows.Scan(&hID, &prevStatus, &newStatus, &changedBy, &reason, &createdAt)
			history = append(history, map[string]interface{}{
				"id": hID, "previous_status": prevStatus, "new_status": newStatus,
				"changed_by": changedBy, "reason": reason, "created_at": createdAt,
			})
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": r, "history": history})
}

func (s *Service) handleAcceptRecommendation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	userID, _ := c.Get("user_id")
	uid, _ := userID.(string)

	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE ai_recommendations SET status = 'accepted', updated_at = NOW()
		WHERE id = $1 AND org_id = $2 AND status = 'pending'`, id, org.ID)
	if err != nil || tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "recommendation not found or not pending"})
		return
	}

	s.recordRecommendationChange(ctx, org.ID, id, "pending", "accepted", uid, "")

	c.JSON(http.StatusOK, gin.H{"message": "recommendation accepted"})
}

func (s *Service) handleDismissRecommendation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	userID, _ := c.Get("user_id")
	uid, _ := userID.(string)

	var req struct {
		Reason string `json:"reason"`
	}
	c.ShouldBindJSON(&req)

	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE ai_recommendations SET status = 'dismissed', dismissed_reason = $1, updated_at = NOW()
		WHERE id = $2 AND org_id = $3 AND status = 'pending'`, req.Reason, id, org.ID)
	if err != nil || tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "recommendation not found or not pending"})
		return
	}

	s.recordRecommendationChange(ctx, org.ID, id, "pending", "dismissed", uid, req.Reason)

	c.JSON(http.StatusOK, gin.H{"message": "recommendation dismissed"})
}

// applyOutcome is what applying a recommendation actually did. Applied is the
// only thing that may move the row to status='applied'.
type applyOutcome struct {
	Action  string `json:"action"`
	Message string `json:"message"`
	Count   int    `json:"count,omitempty"`
	Applied bool   `json:"applied"`
	Refused bool   `json:"-"`
}

func (s *Service) handleApplyRecommendation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	id := c.Param("id")
	userID, _ := c.Get("user_id")
	uid, _ := userID.(string)

	var r Recommendation
	err := s.db.Pool.QueryRow(ctx, `
		SELECT id, recommendation_type, affected_entities FROM ai_recommendations
		WHERE id = $1 AND org_id = $2 AND status IN ('pending', 'accepted')`, id, org.ID,
	).Scan(&r.ID, &r.RecommendationType, &r.AffectedEntities)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "recommendation not found or already resolved"})
		return
	}

	out := s.applyRecommendation(ctx, org.ID, r)

	if !out.Applied {
		// Nothing changed, so the row does not move. Saying "applied" here is
		// what this endpoint used to do for all four of its cases: it reported
		// "Stale accounts have been disabled pending review" and set
		// status='applied' while disabling nobody, which left the console
		// showing a resolved recommendation over an unchanged install.
		status := http.StatusNotImplemented
		if out.Refused {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{
			"error":   out.Message,
			"action":  out.Action,
			"applied": false,
		})
		return
	}

	if _, err := s.db.Pool.Exec(ctx, `
		UPDATE ai_recommendations SET status = 'applied', applied_at = NOW(), applied_by = $1, updated_at = NOW()
		WHERE id = $2 AND org_id = $3`, uid, id, org.ID); err != nil {
		s.logger.Error("failed to mark recommendation applied", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the action was performed but could not be recorded"})
		return
	}
	s.recordRecommendationChange(ctx, org.ID, id, "accepted", "applied", uid, out.Message)

	c.JSON(http.StatusOK, gin.H{"message": out.Message, "applied": true, "result": out})
}

// applyRecommendation performs the action a recommendation type means, and
// says truthfully whether anything happened.
//
// Only two of the six types have a primitive behind them. The other four
// return Applied=false and the handler answers 501 with the reason, rather
// than the previous behaviour of composing a sentence in the past tense
// ("Affected permissions have been flagged for the next access review cycle")
// and writing status='applied' over an install where nothing had changed.
func (s *Service) applyRecommendation(ctx context.Context, orgID string, r Recommendation) applyOutcome {
	switch r.RecommendationType {
	case "mfa_enrollment":
		ids := affectedUserIDs(r.AffectedEntities)
		if len(ids) == 0 {
			return applyOutcome{Action: "no_targets", Message: "the recommendation names no users to remind"}
		}
		// NOT EXISTS is the user's own preference, in the same statement -- this
		// path never went through CreateNotification either.
		tag, err := s.db.Pool.Exec(ctx, `
			INSERT INTO notifications (user_id, channel, type, title, body, metadata, org_id)
			SELECT id, 'in_app', $5::varchar, $2, $3, jsonb_build_object('source', 'ai_recommendation'), org_id
			FROM users WHERE id = ANY($1::uuid[]) AND org_id = $4 AND enabled = true
			  AND NOT EXISTS (SELECT 1 FROM notification_preferences p
			      WHERE p.user_id = users.id AND p.channel = 'in_app' AND p.event_type = $5::varchar AND p.enabled = false)`,
			ids,
			"Set up multi-factor authentication",
			"Your account has no second factor. Add one from Security settings to keep access to your applications.",
			orgID, notifications.TypeSecurity)
		if err != nil {
			s.logger.Error("apply recommendation: MFA reminders failed", zap.Error(err))
			return applyOutcome{Action: "failed", Message: "could not queue the MFA reminders"}
		}
		return applyOutcome{
			Action:  "mfa_reminders_sent",
			Message: fmt.Sprintf("%d MFA enrolment reminder(s) sent", tag.RowsAffected()),
			Count:   int(tag.RowsAffected()),
			Applied: true,
		}

	case "stale_account_cleanup":
		// The generator stores a count rather than ids for this type, so the
		// set is recomputed here with the same predicate. That also means an
		// account that has logged in since the recommendation was raised is
		// no longer disabled by applying it.
		// RETURNING id, because this sever is by PREDICATE rather than by id
		// and the tokens are revoked per user. Without the ids there is
		// nothing to revoke: the statement would disable an arbitrary number
		// of accounts and leave every one of their access tokens answering.
		var disabled []string
		err := jitgrant.InTxKeepingAdministrator(ctx, s.db.Pool, orgID, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `
				UPDATE users SET enabled = false, updated_at = NOW()
				WHERE org_id = $1 AND enabled = true
				AND (last_login_at IS NULL OR last_login_at < NOW() - INTERVAL '90 days')
				RETURNING id::text`, orgID)
			if err != nil {
				return err
			}
			disabled, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		})
		if errors.Is(err, jitgrant.ErrLastAdministrator) {
			return applyOutcome{Action: "refused", Message: "no account was disabled: " + err.Error(), Refused: true}
		}
		if err != nil {
			s.logger.Error("apply recommendation: stale account cleanup failed", zap.Error(err))
			return applyOutcome{Action: "failed", Message: "could not disable the stale accounts"}
		}
		for _, id := range disabled {
			s.revokeAfterSever(ctx, id, "stale account cleanup")
			s.endSessionsAfterDisable(ctx, orgID, id, "stale account cleanup")
			s.signalAfterSever(ctx, orgID, id, "stale account cleanup")
		}
		return applyOutcome{
			Action:  "accounts_disabled",
			Message: fmt.Sprintf("%d stale account(s) disabled", len(disabled)),
			Count:   len(disabled),
			Applied: true,
		}

	case "permission_right_sizing":
		return applyOutcome{
			Action: "manual_action_required",
			Message: "applying this automatically is not implemented: downgrading a role is a governance " +
				"decision. Use Roles to change the assignment, or open an access review for the named users.",
		}
	case "policy_tightening":
		return applyOutcome{
			Action: "manual_action_required",
			Message: "applying this automatically is not implemented: no policy is created from a " +
				"recommendation. Create the conditional access policy on the Access Policies page.",
		}
	case "agent_permission_scoping":
		return applyOutcome{
			Action: "manual_action_required",
			Message: "applying this automatically is not implemented: reducing an agent's scope removes " +
				"permissions it may still use. Adjust them on the AI Agents page.",
		}
	default:
		return applyOutcome{
			Action:  "manual_action_required",
			Message: fmt.Sprintf("no automatic action exists for %q", r.RecommendationType),
		}
	}
}

// affectedUserIDs pulls the user ids out of a recommendation's
// affected_entities array, ignoring the {"type":"summary","count":N} shape the
// aggregate recommendations use.
func affectedUserIDs(raw json.RawMessage) []string {
	var entities []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(raw, &entities); err != nil {
		return nil
	}
	var out []string
	for _, e := range entities {
		if e.Type == "user" && e.ID != "" {
			out = append(out, e.ID)
		}
	}
	return out
}

func (s *Service) handleGenerateRecommendations(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	generated := 0

	// 1. Permission Right-Sizing: users with admin roles but no recent admin activity.
	// audit_events.actor_id is text and categorized by `category`, not dotted
	// event_type values; compare on category and cast the id to text.
	rightSizeRows, err := s.db.Pool.Query(ctx, `
		SELECT u.id, u.username, r.name AS role_name FROM users u
		JOIN user_roles ur ON u.id = ur.user_id AND ur.org_id = u.org_id
		JOIN roles r ON ur.role_id = r.id AND r.org_id = u.org_id
		WHERE r.name IN ('admin', 'super_admin') AND u.enabled = true
		AND u.org_id = $1
		AND u.id::text NOT IN (
			SELECT actor_id FROM audit_events
			WHERE category IN ('user_management', 'configuration', 'governance')
			AND timestamp > NOW() - INTERVAL '30 days'
			AND org_id = $1
		) LIMIT 20`, org.ID)
	if err != nil {
		s.logger.Warn("recommendations: right-sizing query failed", zap.Error(err))
	} else {
		defer rightSizeRows.Close()
		entities := []map[string]interface{}{}
		for rightSizeRows.Next() {
			var uid, uname, role string
			rightSizeRows.Scan(&uid, &uname, &role)
			entities = append(entities, map[string]interface{}{"type": "user", "id": uid, "name": uname, "role": role})
		}
		if len(entities) > 0 {
			entitiesJSON, _ := json.Marshal(entities)
			actionJSON, _ := json.Marshal(map[string]interface{}{
				"action": "downgrade_role", "from": "admin", "to": "user",
				"reason": "No admin activity in 30 days",
			})
			if s.createRecommendation(ctx, org.ID, "permission_right_sizing", "security",
				fmt.Sprintf("%d users have admin roles but no admin activity", len(entities)),
				"These users have elevated privileges they haven't used in the last 30 days. Consider downgrading their roles to follow the principle of least privilege.",
				"high", "low", entitiesJSON, actionJSON) {
				generated++
			}
		}
	}

	// 2. MFA Enrollment: frequently-active users without any MFA method.
	// mfa_totp has `enabled` (there is no `verified` column).
	mfaRows, err := s.db.Pool.Query(ctx, `
		SELECT u.id, u.username, COUNT(ae.id) AS login_count FROM users u
		JOIN audit_events ae ON u.id::text = ae.actor_id AND ae.org_id = u.org_id
		WHERE ae.event_type = 'authentication' AND ae.timestamp > NOW() - INTERVAL '30 days'
		AND u.org_id = $1
		AND u.id NOT IN (SELECT DISTINCT user_id FROM mfa_totp WHERE enabled = true AND org_id = $1)
		AND u.id NOT IN (SELECT DISTINCT user_id FROM mfa_webauthn WHERE org_id = $1)
		AND u.enabled = true
		GROUP BY u.id, u.username HAVING COUNT(ae.id) > 5
		LIMIT 20`, org.ID)
	if err != nil {
		s.logger.Warn("recommendations: mfa-enrollment query failed", zap.Error(err))
	} else {
		defer mfaRows.Close()
		entities := []map[string]interface{}{}
		for mfaRows.Next() {
			var uid, uname string
			var cnt int
			mfaRows.Scan(&uid, &uname, &cnt)
			entities = append(entities, map[string]interface{}{"type": "user", "id": uid, "name": uname, "login_count": cnt})
		}
		if len(entities) > 0 {
			entitiesJSON, _ := json.Marshal(entities)
			actionJSON, _ := json.Marshal(map[string]interface{}{
				"action": "enforce_mfa", "methods": []string{"totp", "webauthn", "push"},
			})
			if s.createRecommendation(ctx, org.ID, "mfa_enrollment", "security",
				fmt.Sprintf("%d active users have no MFA configured", len(entities)),
				"These frequently active users don't have any MFA method enabled, creating a significant security risk.",
				"high", "medium", entitiesJSON, actionJSON) {
				generated++
			}
		}
	}

	// 3. Stale Account Cleanup. The column is `last_login_at`.
	var staleCount int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM users WHERE enabled = true
		AND (last_login_at IS NULL OR last_login_at < NOW() - INTERVAL '90 days')
		AND org_id = $1`, org.ID).Scan(&staleCount); err != nil {
		s.logger.Warn("recommendations: stale-account query failed", zap.Error(err))
	}
	if staleCount > 0 {
		actionJSON, _ := json.Marshal(map[string]interface{}{
			"action": "disable_accounts", "threshold_days": 90,
		})
		entitiesJSON, _ := json.Marshal([]map[string]interface{}{
			{"type": "summary", "count": staleCount},
		})
		if s.createRecommendation(ctx, org.ID, "stale_account_cleanup", "governance",
			fmt.Sprintf("%d accounts inactive for 90+ days", staleCount),
			"These accounts have not been used in over 90 days and should be reviewed for deactivation to reduce attack surface.",
			"medium", "low", entitiesJSON, actionJSON) {
			generated++
		}
	}

	// 4. Policy Coverage Gaps. There is no policy_rules.target_applications column
	// and no reliable app<->policy join in the deployed schema, so flag apps when
	// the org has enabled applications but no enabled policies at all.
	var unprotectedApps int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM applications a
		WHERE a.org_id = $1 AND a.enabled = true
		AND NOT EXISTS (SELECT 1 FROM policies p WHERE p.org_id = $1 AND p.enabled = true)`, org.ID).Scan(&unprotectedApps); err != nil {
		s.logger.Warn("recommendations: policy-coverage query failed", zap.Error(err))
	}
	if unprotectedApps > 0 {
		actionJSON, _ := json.Marshal(map[string]interface{}{
			"action": "create_default_policy", "type": "conditional_access",
		})
		entitiesJSON, _ := json.Marshal([]map[string]interface{}{
			{"type": "summary", "count": unprotectedApps},
		})
		if s.createRecommendation(ctx, org.ID, "policy_tightening", "compliance",
			fmt.Sprintf("%d applications have no access policy", unprotectedApps),
			"These applications lack conditional access policies, meaning any authenticated user can access them without additional controls.",
			"medium", "medium", entitiesJSON, actionJSON) {
			generated++
		}
	}

	// 5. Agent Permission Scoping: active agents with more granted permissions than
	// resource types they've touched recently.
	agentRows, err := s.db.Pool.Query(ctx, `
		SELECT a.id, a.name, COUNT(p.id) AS perm_count,
			COUNT(DISTINCT act.resource_type) AS used_resources
		FROM ai_agents a
		LEFT JOIN ai_agent_permissions p ON a.id = p.agent_id AND p.org_id = a.org_id
		LEFT JOIN ai_agent_activity act ON a.id = act.agent_id AND act.org_id = a.org_id AND act.created_at > NOW() - INTERVAL '30 days'
		WHERE a.org_id = $1 AND a.status = 'active'
		GROUP BY a.id, a.name
		HAVING COUNT(p.id) > COUNT(DISTINCT act.resource_type) * 2`, org.ID)
	if err != nil {
		s.logger.Warn("recommendations: agent-scoping query failed", zap.Error(err))
	} else {
		defer agentRows.Close()
		entities := []map[string]interface{}{}
		for agentRows.Next() {
			var aid, aname string
			var permCount, usedResources int
			agentRows.Scan(&aid, &aname, &permCount, &usedResources)
			entities = append(entities, map[string]interface{}{
				"type": "ai_agent", "id": aid, "name": aname,
				"total_permissions": permCount, "used_resources": usedResources,
			})
		}
		if len(entities) > 0 {
			entitiesJSON, _ := json.Marshal(entities)
			actionJSON, _ := json.Marshal(map[string]interface{}{
				"action": "scope_reduction", "reason": "Unused permissions detected",
			})
			if s.createRecommendation(ctx, org.ID, "agent_permission_scoping", "security",
				fmt.Sprintf("%d AI agents have over-broad permissions", len(entities)),
				"These AI agents have more permissions than they actively use. Consider reducing their scope.",
				"medium", "low", entitiesJSON, actionJSON) {
				generated++
			}
		}
	}

	// 6. Compliance gap detection: MFA adoption below target. mfa_totp uses
	// `enabled`, not `verified`. Only emit when the org actually has users, so an
	// empty org doesn't produce a spurious "0% adoption" recommendation.
	var mfaAdoptionPct int
	var totalU, mfaU int
	if err := s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE enabled = true AND org_id = $1", org.ID).Scan(&totalU); err != nil {
		s.logger.Warn("recommendations: user-count query failed", zap.Error(err))
	}
	if err := s.db.Pool.QueryRow(ctx, "SELECT COUNT(DISTINCT user_id) FROM mfa_totp WHERE enabled = true AND org_id = $1", org.ID).Scan(&mfaU); err != nil {
		s.logger.Warn("recommendations: mfa-count query failed", zap.Error(err))
	}
	if totalU > 0 {
		mfaAdoptionPct = (mfaU * 100) / totalU
	}
	if totalU > 0 && mfaAdoptionPct < 90 {
		actionJSON, _ := json.Marshal(map[string]interface{}{
			"action": "enforce_mfa_policy", "target_adoption": 90,
		})
		supportJSON, _ := json.Marshal(map[string]interface{}{
			"current_adoption": mfaAdoptionPct, "target": 90,
			"compliance_frameworks": []string{"SOC2", "ISO27001", "NIST"},
		})
		// Carry the supporting data through createRecommendation so we don't need a
		// second UPDATE (Postgres does not accept ORDER BY/LIMIT on a plain UPDATE).
		if s.createRecommendationWithSupport(ctx, org.ID, "compliance_gap", "compliance",
			fmt.Sprintf("MFA adoption at %d%% - below 90%% compliance target", mfaAdoptionPct),
			"SOC 2, ISO 27001, and NIST frameworks recommend MFA adoption above 90% for all users.",
			"high", "medium", json.RawMessage(`[]`), actionJSON, supportJSON) {
			generated++
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "recommendation generation complete", "generated": generated})
}

func (s *Service) handleRecommendationStats(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	result := make(map[string]interface{})

	// Counts by status
	statusRows, err := s.db.Pool.Query(ctx, "SELECT status, COUNT(*) FROM ai_recommendations WHERE org_id = $1 GROUP BY status", org.ID)
	if err == nil {
		defer statusRows.Close()
		byStatus := map[string]int{}
		for statusRows.Next() {
			var st string
			var cnt int
			statusRows.Scan(&st, &cnt)
			byStatus[st] = cnt
		}
		result["by_status"] = byStatus
	}

	// Counts by category
	catRows, err := s.db.Pool.Query(ctx, "SELECT category, COUNT(*) FROM ai_recommendations WHERE org_id = $1 AND status = 'pending' GROUP BY category", org.ID)
	if err == nil {
		defer catRows.Close()
		byCat := map[string]int{}
		for catRows.Next() {
			var cat string
			var cnt int
			catRows.Scan(&cat, &cnt)
			byCat[cat] = cnt
		}
		result["pending_by_category"] = byCat
	}

	// Acceptance rate
	var totalResolved, accepted int
	q := s.newTileQuery(ctx)
	q.scan("resolved recommendations", &totalResolved, "SELECT COUNT(*) FROM ai_recommendations WHERE org_id = $1 AND status IN ('accepted', 'applied', 'dismissed')", org.ID)
	if q.failed(c) {
		return
	}
	q.scan("accepted recommendations", &accepted, "SELECT COUNT(*) FROM ai_recommendations WHERE org_id = $1 AND status IN ('accepted', 'applied')", org.ID)
	if totalResolved > 0 {
		result["acceptance_rate"] = float64(accepted) / float64(totalResolved) * 100
	} else {
		result["acceptance_rate"] = 0
	}
	result["total_resolved"] = totalResolved
	result["total_accepted"] = accepted

	// Impact by category
	impactRows, err := s.db.Pool.Query(ctx, "SELECT category, impact, COUNT(*) FROM ai_recommendations WHERE org_id = $1 GROUP BY category, impact ORDER BY category", org.ID)
	if err == nil {
		defer impactRows.Close()
		impactMap := []map[string]interface{}{}
		for impactRows.Next() {
			var cat, imp string
			var cnt int
			impactRows.Scan(&cat, &imp, &cnt)
			impactMap = append(impactMap, map[string]interface{}{"category": cat, "impact": imp, "count": cnt})
		}
		result["impact_distribution"] = impactMap
	}

	c.JSON(http.StatusOK, result)
}

// --- Helper ---

// createRecommendation inserts a pending recommendation for orgID unless an
// identical pending one already exists in that org. It returns true only when
// a row was actually written, so the generate handler counts real inserts
// rather than attempts. Any DB error is logged (previously it was silently
// swallowed, which made the endpoint report "generated: N" while persisting
// nothing).
func (s *Service) createRecommendation(ctx context.Context, orgID, recType, category, title, description, impact, effort string, entities, action json.RawMessage) bool {
	return s.createRecommendationWithSupport(ctx, orgID, recType, category, title, description, impact, effort, entities, action, nil)
}

// createRecommendationWithSupport is createRecommendation plus an optional
// supporting_data payload written in the same statement. The SELECT operands are
// explicitly cast so Postgres can deduce parameter types even when the row is
// filtered out by NOT EXISTS (an untyped SELECT of only bind params otherwise
// fails with "inconsistent types deduced for parameter"). The dedupe is per
// org: the same title in another tenant is a different recommendation.
func (s *Service) createRecommendationWithSupport(ctx context.Context, orgID, recType, category, title, description, impact, effort string, entities, action, support json.RawMessage) bool {
	if support == nil {
		support = json.RawMessage(`{}`)
	}
	tag, err := s.db.Pool.Exec(ctx, `
		INSERT INTO ai_recommendations (org_id, recommendation_type, category, title, description, impact, effort, affected_entities, suggested_action, supporting_data)
		SELECT $10::uuid, $1::varchar, $2::varchar, $3::varchar, $4::text, $5::varchar, $6::varchar, $7::jsonb, $8::jsonb, $9::jsonb
		WHERE NOT EXISTS (
			SELECT 1 FROM ai_recommendations WHERE org_id = $10::uuid AND recommendation_type = $1 AND title = $3 AND status = 'pending'
		)`,
		recType, category, title, description, impact, effort, entities, action, support, orgID)
	if err != nil {
		s.logger.Error("failed to insert recommendation",
			zap.String("type", recType), zap.String("title", title), zap.Error(err))
		return false
	}
	return tag.RowsAffected() > 0
}

// recordRecommendationChange writes the accountability row for a status change
// on a recommendation: who moved it, from what to what, and why.
//
// All three call sites discarded its error, so a recommendation could show
// 'accepted' or 'dismissed' or 'applied' with nothing anywhere saying which
// administrator did it -- the history panel on the recommendation would simply
// be empty, and empty looks like "nobody has touched this" rather than "the
// record was lost". The state change is already committed by the time this
// runs, so it cannot be undone here; what it can do is say so.
func (s *Service) recordRecommendationChange(ctx context.Context, orgID, id, from, to, by, reason string) {
	if _, err := s.db.Pool.Exec(ctx, `
		INSERT INTO recommendation_history (org_id, recommendation_id, previous_status, new_status, changed_by, reason)
		VALUES ($1, $2, $3, $4, $5, $6)`, orgID, id, from, to, by, reason); err != nil {
		s.logger.Error("recommendation status changed but the change was not recorded; "+
			"its history will not show who did this",
			logsafe.String("recommendation_id", id),
			zap.String("from", from), zap.String("to", to), zap.Error(err))
	}
}
