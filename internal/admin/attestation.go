package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/notifications"
	"github.com/openidx/openidx/internal/webhooks"
)

// AttestationCampaign represents a certification/attestation campaign
type AttestationCampaign struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	Description         string          `json:"description"`
	CampaignType        string          `json:"campaign_type"`
	Scope               json.RawMessage `json:"scope"`
	ReviewerStrategy    string          `json:"reviewer_strategy"`
	ReviewerID          *string         `json:"reviewer_id,omitempty"`
	Status              string          `json:"status"`
	DueDate             *time.Time      `json:"due_date"`
	ReminderDays        json.RawMessage `json:"reminder_days"`
	EscalationAfterDays int             `json:"escalation_after_days"`
	AutoRevokeOnExpiry  bool            `json:"auto_revoke_on_expiry"`
	CreatedBy           *string         `json:"created_by"`
	CreatedAt           time.Time       `json:"created_at"`
	CompletedAt         *time.Time      `json:"completed_at"`
	// Computed fields
	TotalItems     int `json:"total_items,omitempty"`
	CertifiedCount int `json:"certified_count,omitempty"`
	RevokedCount   int `json:"revoked_count,omitempty"`
	PendingCount   int `json:"pending_count,omitempty"`
}

// AttestationItem represents an individual item in an attestation campaign
type AttestationItem struct {
	ID           string     `json:"id"`
	CampaignID   string     `json:"campaign_id"`
	ReviewerID   *string    `json:"reviewer_id"`
	ReviewerName string     `json:"reviewer_name,omitempty"`
	UserID       *string    `json:"user_id"`
	UserName     string     `json:"user_name,omitempty"`
	ResourceType string     `json:"resource_type"`
	ResourceID   *string    `json:"resource_id"`
	ResourceName string     `json:"resource_name"`
	Decision     string     `json:"decision"`
	DelegatedTo  *string    `json:"delegated_to"`
	DelegatedAt  *time.Time `json:"delegated_at"`
	Comments     string     `json:"comments"`
	DecidedAt    *time.Time `json:"decided_at"`
	// DecidedBy is empty for an undecided item and for one the deadline decided.
	DecidedBy     *string    `json:"decided_by"`
	DecidedByName string     `json:"decided_by_name,omitempty"`
	RemindedAt    *time.Time `json:"reminded_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

// --- Handlers ---

// attestationScope says whose attestation items the caller works on: every one
// for an administrator (""), and for anyone else those they are the reviewer
// of, by their own id. It answers 401 and false for a caller with no id.
func attestationScope(c *gin.Context) (string, bool) {
	for _, role := range []auth.Role{auth.RoleSuperAdmin, auth.RoleAdmin} {
		if ok, _ := auth.HasRoleInContext(c, role); ok {
			return "", true
		}
	}
	id := c.GetString("user_id")
	if id == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user not authenticated"})
		return "", false
	}
	return id, true
}

// attestationItemOf limits attestation_items rows to the reviewer that
// parameter param holds, or to none when it is empty.
func attestationItemOf(param string) string {
	return " AND (" + param + "::text = '' OR reviewer_id::text = " + param + "::text)"
}

func (s *Service) handleListAttestationCampaigns(c *gin.Context) {
	reviewer, ok := attestationScope(c)
	if !ok {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	mine := attestationItemOf("$2")
	rows, err := s.db.Pool.Query(c.Request.Context(),
		// COALESCE on description: the column is nullable, this scans it into a
		// string, and a scan failure is swallowed by the loop's `continue` — so a
		// NULL-description row would drop out of the certification list with no
		// error anywhere. The create path always writes "", so this is not
		// reachable through the API; a row inserted any other way would vanish.
		`SELECT ac.id, ac.name, COALESCE(ac.description, ''), ac.campaign_type, ac.scope, ac.reviewer_strategy,
		        ac.status, ac.due_date, ac.reminder_days, ac.escalation_after_days, ac.auto_revoke_on_expiry,
		        ac.created_by, ac.created_at, ac.completed_at, ac.reviewer_id::text,
		        COALESCE((SELECT COUNT(*) FROM attestation_items WHERE campaign_id = ac.id AND org_id = $1`+mine+`), 0),
		        COALESCE((SELECT COUNT(*) FROM attestation_items WHERE campaign_id = ac.id AND org_id = $1 AND decision = 'certified'`+mine+`), 0),
		        COALESCE((SELECT COUNT(*) FROM attestation_items WHERE campaign_id = ac.id AND org_id = $1 AND decision = 'revoked'`+mine+`), 0),
		        COALESCE((SELECT COUNT(*) FROM attestation_items WHERE campaign_id = ac.id AND org_id = $1 AND decision = 'pending'`+mine+`), 0)
		 FROM attestation_campaigns ac WHERE ac.org_id = $1
		   AND ($2::text = '' OR EXISTS (SELECT 1 FROM attestation_items WHERE campaign_id = ac.id AND org_id = $1`+mine+`))
		 ORDER BY ac.created_at DESC`, org.ID, reviewer)
	if err != nil {
		s.logger.Error("Failed to list attestation campaigns", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list campaigns"})
		return
	}
	defer rows.Close()

	var campaigns []AttestationCampaign
	for rows.Next() {
		var ac AttestationCampaign
		if err := rows.Scan(&ac.ID, &ac.Name, &ac.Description, &ac.CampaignType, &ac.Scope,
			&ac.ReviewerStrategy, &ac.Status, &ac.DueDate, &ac.ReminderDays,
			&ac.EscalationAfterDays, &ac.AutoRevokeOnExpiry, &ac.CreatedBy,
			&ac.CreatedAt, &ac.CompletedAt, &ac.ReviewerID,
			&ac.TotalItems, &ac.CertifiedCount, &ac.RevokedCount, &ac.PendingCount); err != nil {
			continue
		}
		campaigns = append(campaigns, ac)
	}
	if campaigns == nil {
		campaigns = []AttestationCampaign{}
	}
	c.JSON(http.StatusOK, gin.H{"data": campaigns})
}

func (s *Service) handleCreateAttestationCampaign(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	var req struct {
		Name                string          `json:"name"`
		Description         string          `json:"description"`
		CampaignType        string          `json:"campaign_type"`
		Scope               json.RawMessage `json:"scope"`
		ReviewerStrategy    string          `json:"reviewer_strategy"`
		ReviewerID          string          `json:"reviewer_id"`
		DueDate             *time.Time      `json:"due_date"`
		ReminderDays        json.RawMessage `json:"reminder_days"`
		EscalationAfterDays int             `json:"escalation_after_days"`
		AutoRevokeOnExpiry  bool            `json:"auto_revoke_on_expiry"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if req.Name == "" || req.CampaignType == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and campaign_type are required"})
		return
	}

	validTypes := map[string]bool{
		"manager_review": true, "application_access": true,
		"role_certification": true, "entitlement_review": true,
		"vault_access": true, "rotation_policy": true,
	}
	if !validTypes[req.CampaignType] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid campaign type"})
		return
	}

	if attestationNarrowed(req.Scope) {
		c.JSON(http.StatusBadRequest, gin.H{"error": attestationNoScope})
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	scope := req.Scope
	if scope == nil {
		scope = json.RawMessage("{}")
	}
	reminderDays := req.ReminderDays
	if reminderDays == nil {
		reminderDays = json.RawMessage("[7, 3, 1]")
	}
	if req.ReviewerStrategy == "" {
		req.ReviewerStrategy = "manager"
	}
	if req.EscalationAfterDays <= 0 {
		req.EscalationAfterDays = 14
	}

	if req.ReviewerStrategy != attestationSpecificUser {
		req.ReviewerID = ""
	}
	if !s.acceptAttestationReviewer(c, s.db.Pool, org.ID, req.CampaignType, req.ReviewerStrategy, req.ReviewerID) {
		return
	}

	if why := attestationSettings(reminderDays, req.EscalationAfterDays, req.AutoRevokeOnExpiry, req.DueDate); why != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": why})
		return
	}

	var id string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`INSERT INTO attestation_campaigns (org_id, name, description, campaign_type, scope, reviewer_strategy,
		  due_date, reminder_days, escalation_after_days, auto_revoke_on_expiry, created_by, reviewer_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id`,
		org.ID, req.Name, req.Description, req.CampaignType, scope, req.ReviewerStrategy,
		req.DueDate, reminderDays, req.EscalationAfterDays, req.AutoRevokeOnExpiry, nilIfEmpty(userIDStr),
		nilIfEmpty(req.ReviewerID),
	).Scan(&id)
	if err != nil {
		s.logger.Error("Failed to create attestation campaign", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create campaign"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"id": id, "status": "draft"})
}

func (s *Service) handleGetAttestationCampaign(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	id := c.Param("id")
	var ac AttestationCampaign
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id, name, COALESCE(description, ''), campaign_type, scope, reviewer_strategy, status, due_date,
		        reminder_days, escalation_after_days, auto_revoke_on_expiry, created_by, created_at, completed_at,
		        reviewer_id::text
		 FROM attestation_campaigns WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(&ac.ID, &ac.Name, &ac.Description, &ac.CampaignType, &ac.Scope, &ac.ReviewerStrategy,
		&ac.Status, &ac.DueDate, &ac.ReminderDays, &ac.EscalationAfterDays,
		&ac.AutoRevokeOnExpiry, &ac.CreatedBy, &ac.CreatedAt, &ac.CompletedAt, &ac.ReviewerID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Campaign not found"})
		return
	}

	// Get item counts. These four are what the campaign page shows an approver
	// -- how much is done and how much is left -- and every error was
	// discarded, so a campaign that could not be counted rendered as a campaign
	// with nothing in it.
	q := s.newTileQuery(c.Request.Context())
	q.scan("campaign items", &ac.TotalItems,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2", id, org.ID)
	q.scan("certified items", &ac.CertifiedCount,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'certified'", id, org.ID)
	q.scan("revoked items", &ac.RevokedCount,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'revoked'", id, org.ID)
	q.scan("pending items", &ac.PendingCount,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'pending'", id, org.ID)
	if q.failed(c) {
		return
	}

	c.JSON(http.StatusOK, ac)
}

func (s *Service) handleUpdateAttestationCampaign(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	id := c.Param("id")

	// Only allow updating draft campaigns
	var status, campaignType, strategy, reviewerID string
	var dueDate *time.Time
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT status, campaign_type, COALESCE(reviewer_strategy, ''), COALESCE(reviewer_id::text, ''), due_date
		   FROM attestation_campaigns WHERE id = $1 AND org_id = $2`, id, org.ID).Scan(&status, &campaignType, &strategy, &reviewerID, &dueDate)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Campaign not found"})
		return
	}
	if status != "draft" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Can only update draft campaigns"})
		return
	}

	var req struct {
		Name                *string          `json:"name"`
		Description         *string          `json:"description"`
		Scope               *json.RawMessage `json:"scope"`
		ReviewerStrategy    *string          `json:"reviewer_strategy"`
		ReviewerID          *string          `json:"reviewer_id"`
		DueDate             *time.Time       `json:"due_date"`
		ReminderDays        *json.RawMessage `json:"reminder_days"`
		EscalationAfterDays *int             `json:"escalation_after_days"`
		AutoRevokeOnExpiry  *bool            `json:"auto_revoke_on_expiry"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if req.Scope != nil && attestationNarrowed(*req.Scope) {
		c.JSON(http.StatusBadRequest, gin.H{"error": attestationNoScope})
		return
	}
	reminderDays, escalation, autoRevoke := json.RawMessage("[]"), 1, false
	if req.ReminderDays != nil {
		reminderDays = *req.ReminderDays
	}
	if req.EscalationAfterDays != nil {
		escalation = *req.EscalationAfterDays
	}
	if req.AutoRevokeOnExpiry != nil {
		autoRevoke = *req.AutoRevokeOnExpiry
	}
	if req.DueDate != nil {
		dueDate = req.DueDate
	}
	if why := attestationSettings(reminderDays, escalation, autoRevoke, dueDate); why != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": why})
		return
	}

	sets := []string{}
	args := []interface{}{}
	argIdx := 1

	if req.Name != nil {
		sets = append(sets, pf("name = $%d", argIdx))
		args = append(args, *req.Name)
		argIdx++
	}
	if req.Description != nil {
		sets = append(sets, pf("description = $%d", argIdx))
		args = append(args, *req.Description)
		argIdx++
	}
	if req.Scope != nil {
		sets = append(sets, pf("scope = $%d", argIdx))
		args = append(args, *req.Scope)
		argIdx++
	}
	if req.ReviewerStrategy != nil || req.ReviewerID != nil {
		if req.ReviewerStrategy != nil {
			strategy = *req.ReviewerStrategy
		}
		if req.ReviewerID != nil {
			reviewerID = *req.ReviewerID
		}
		if strategy != attestationSpecificUser {
			reviewerID = ""
		}
		if !s.acceptAttestationReviewer(c, s.db.Pool, org.ID, campaignType, strategy, reviewerID) {
			return
		}
		sets = append(sets, pf("reviewer_strategy = $%d", argIdx), pf("reviewer_id = $%d", argIdx+1))
		args = append(args, strategy, nilIfEmpty(reviewerID))
		argIdx += 2
	}
	if req.DueDate != nil {
		sets = append(sets, pf("due_date = $%d", argIdx))
		args = append(args, *req.DueDate)
		argIdx++
	}
	if req.ReminderDays != nil {
		sets = append(sets, pf("reminder_days = $%d", argIdx))
		args = append(args, *req.ReminderDays)
		argIdx++
	}
	if req.EscalationAfterDays != nil {
		sets = append(sets, pf("escalation_after_days = $%d", argIdx))
		args = append(args, *req.EscalationAfterDays)
		argIdx++
	}
	if req.AutoRevokeOnExpiry != nil {
		sets = append(sets, pf("auto_revoke_on_expiry = $%d", argIdx))
		args = append(args, *req.AutoRevokeOnExpiry)
		argIdx++
	}

	if len(sets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No fields to update"})
		return
	}

	args = append(args, id, org.ID)
	query := pf("UPDATE attestation_campaigns SET %s WHERE id = $%d AND org_id = $%d AND status = 'draft'",
		joinSetClauses(sets), argIdx, argIdx+1)
	tag, err := s.db.Pool.Exec(c.Request.Context(), query, args...)
	if err != nil {
		s.logger.Error("Failed to update campaign", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update campaign"})
		return
	}
	if tag.RowsAffected() == 0 { // launched since it was read
		c.JSON(http.StatusBadRequest, gin.H{"error": "Can only update draft campaigns"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Campaign updated"})
}

func (s *Service) handleLaunchAttestationCampaign(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Launch is a claim, and it used to be a check-then-act with the act
	// unchecked: read the status, refuse if it was not 'draft', generate the
	// items, then move the campaign to 'active' with an Exec whose error was
	// discarded. Two things went wrong with that.
	//
	// A failed status write left the campaign in 'draft' with a full set of
	// items already generated -- and the handler answered "Campaign launched".
	// The next launch passed the draft check and generated every item a second
	// time, so each reviewer saw the same entitlement twice and a completed
	// certification could never reconcile.
	//
	// Two launches arriving together did the same thing without any failure at
	// all: both read 'draft' before either wrote. One conditional UPDATE
	// settles it under the row lock, before any item exists.
	id := c.Param("id")
	// The claim and the items commit together: a campaign whose items could not
	// all be created stays a draft. The draft is locked from the first read, so the
	// settings checked are the ones it launches with.
	ctx := c.Request.Context()
	fail := func(err error) {
		s.logger.Error("could not launch an attestation campaign", logsafe.String("campaign_id", id), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to launch campaign"})
	}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A reviewer picked for a draft may since have been disabled. Refuse before
	// the claim, so the campaign stays a draft that can be corrected. A campaign
	// that is not a draft is answered by the claim below.
	var draft AttestationCampaign
	var picked string
	var scope json.RawMessage
	err = tx.QueryRow(ctx,
		`SELECT campaign_type, COALESCE(reviewer_strategy, ''), COALESCE(reviewer_id::text, ''),
		        due_date, COALESCE(auto_revoke_on_expiry, false), COALESCE(scope, '{}')
		   FROM attestation_campaigns WHERE id = $1 AND org_id = $2 AND status = 'draft' FOR UPDATE`, id, org.ID,
	).Scan(&draft.CampaignType, &draft.ReviewerStrategy, &picked, &draft.DueDate, &draft.AutoRevokeOnExpiry, &scope)
	switch {
	case err == nil:
		// Stored before a scope was refused: launching would review everything.
		if attestationNarrowed(scope) {
			c.JSON(http.StatusBadRequest, gin.H{"error": attestationNoScope})
			return
		}
		if draft.DueDate != nil && !draft.DueDate.After(time.Now()) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "the due date has passed: set a later one"})
			return
		}
		if draft.AutoRevokeOnExpiry && draft.DueDate == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": attestationNeedsDueDate})
			return
		}
		if draft.ReviewerStrategy == attestationSpecificUser || draft.ReviewerStrategy == attestationOwner {
			if !s.acceptAttestationReviewer(c, tx, org.ID, draft.CampaignType, draft.ReviewerStrategy, picked) {
				return
			}
		}
	case !errors.Is(err, pgx.ErrNoRows):
		s.logger.Error("could not launch an attestation campaign", logsafe.String("campaign_id", id), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to launch campaign"})
		return
	}

	var ac AttestationCampaign
	err = tx.QueryRow(ctx,
		`UPDATE attestation_campaigns SET status = 'active'
		  WHERE id = $1 AND org_id = $2 AND status = 'draft'
		  RETURNING id, campaign_type, scope, reviewer_strategy, status, reviewer_id::text`, id, org.ID,
	).Scan(&ac.ID, &ac.CampaignType, &ac.Scope, &ac.ReviewerStrategy, &ac.Status, &ac.ReviewerID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Either it does not exist here, or it is not a draft. Say which.
		var status string
		if lookupErr := tx.QueryRow(ctx,
			`SELECT status FROM attestation_campaigns WHERE id = $1 AND org_id = $2`, id, org.ID,
		).Scan(&status); lookupErr != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "Campaign not found"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Campaign is already launched", "status": status})
		return
	}
	if err != nil {
		fail(err)
		return
	}

	// Generate attestation items based on campaign type
	itemsCreated, unassigned, err := s.generateAttestationItems(ctx, tx, org.ID, ac)
	if err != nil {
		fail(err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		fail(err)
		return
	}
	s.tellAttestationReviewers(ctx, org.ID, ac.ID, "")

	c.JSON(http.StatusOK, gin.H{"message": "Campaign launched", "items_created": itemsCreated, "items_unassigned": unassigned})
}

// attestationSources lists, per campaign type, what the organization ($1) has to
// review: the item's user (none when the access is not a user's), the resource,
// its name, and the type the entitlement catalog knows it by.
var attestationSources = map[string]struct{ itemType, sql string }{
	"role_certification": {"role", `
		SELECT ur.user_id::text, ur.role_id::text, r.name, 'role'
		  FROM user_roles ur
		  JOIN users u ON ur.user_id = u.id AND u.org_id = ur.org_id
		  JOIN roles r ON ur.role_id = r.id AND r.org_id = ur.org_id
		 WHERE ur.org_id = $1 AND u.enabled = true`},
	"application_access": {"application", `
		SELECT uaa.user_id::text, uaa.application_id::text, a.name, 'application'
		  FROM user_application_assignments uaa
		  JOIN users u ON uaa.user_id = u.id AND u.org_id = uaa.org_id
		  JOIN applications a ON uaa.application_id = a.id AND a.org_id = uaa.org_id
		 WHERE uaa.org_id = $1 AND u.enabled = true
		   AND (uaa.expires_at IS NULL OR uaa.expires_at > NOW())`},
	"manager_review": {"group", `
		SELECT gm.user_id::text, gm.group_id::text, g.name, 'group'
		  FROM group_memberships gm
		  JOIN users u ON gm.user_id = u.id AND u.org_id = gm.org_id
		  JOIN groups g ON gm.group_id = g.id AND g.org_id = gm.org_id
		 WHERE gm.org_id = $1 AND u.enabled = true`},
	"entitlement_review": {"entitlement", `
		SELECT ur.user_id::text, r.id::text, 'Role: ' || r.name, 'role'
		  FROM user_roles ur
		  JOIN users u ON ur.user_id = u.id AND u.org_id = ur.org_id
		  JOIN roles r ON ur.role_id = r.id AND r.org_id = ur.org_id
		 WHERE ur.org_id = $1 AND u.enabled = true AND r.name IN ('admin', 'manager')`},
	// A grant to a group or a role has no user; the grant itself is reviewed.
	"vault_access": {"vault_access", `
		SELECT u.id::text, vag.id::text, s.name || ':' || array_to_string(vag.actions, ','), 'vault_access'
		  FROM vault_access_grants vag
		  JOIN vault_secrets s ON s.id = vag.secret_id
		  LEFT JOIN users u ON u.id = vag.principal_id AND u.org_id = vag.org_id
		 WHERE vag.org_id = $1 AND (vag.expires_at IS NULL OR vag.expires_at > NOW())`},
	// No subject user and no owner: the picked user, else an administrator.
	"rotation_policy": {"rotation_policy", `
		SELECT NULL::text, p.id::text, s.name || ':' || p.connector_type, 'rotation_policy'
		  FROM credential_rotation_policies p
		  JOIN vault_secrets s ON s.id = p.secret_id
		 WHERE p.org_id = $1 AND p.enabled = true`},
}

// generateAttestationItems writes the campaign's items in tx and counts them,
// and those left with no reviewer. Any item it cannot read or write fails the
// whole set.
func (s *Service) generateAttestationItems(ctx context.Context, tx pgx.Tx, orgID string, ac AttestationCampaign) (items, unassigned int, err error) {
	source, ok := attestationSources[ac.CampaignType]
	if !ok {
		return 0, 0, nil
	}
	rows, err := tx.Query(ctx, source.sql, orgID)
	if err != nil {
		return 0, 0, err
	}
	type entry struct {
		UserID                        *string
		ResourceID, Name, CatalogType string
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		subject := ""
		if e.UserID != nil {
			subject = *e.UserID
		}
		reviewer, err := s.attestationReviewer(ctx, tx, orgID, ac, subject, e.CatalogType, e.ResourceID)
		if err != nil {
			return 0, 0, err
		}
		if reviewer == nil {
			unassigned++
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO attestation_items (campaign_id, org_id, reviewer_id, user_id, resource_type, resource_id, resource_name)
			 VALUES ($1, $2, $3, $4, $5, $6, left($7, 255))`,
			ac.ID, orgID, reviewer, e.UserID, source.itemType, e.ResourceID, e.Name); err != nil {
			return 0, 0, err
		}
	}
	return len(entries), unassigned, nil
}

const attestationNoScope = "scope is not supported: a campaign reviews everything of its type; clear it with {}"

// attestationNarrowed reports a scope that asks for less than everything.
func attestationNarrowed(scope json.RawMessage) bool {
	var fields map[string]any
	return len(scope) > 0 && (json.Unmarshal(scope, &fields) != nil || len(fields) > 0)
}

const attestationNeedsDueDate = "auto_revoke_on_expiry needs a due_date"

// attestationSettings says why the due-date sweep could not act on a
// campaign's settings, or "" when it can. reminderDays is the days before the
// due date on which reviewers are reminded.
func attestationSettings(reminderDays json.RawMessage, escalationDays int, autoRevoke bool, dueDate *time.Time) string {
	var days []int
	if err := json.Unmarshal(reminderDays, &days); err != nil || len(days) > 10 {
		return "reminder_days must be a list of at most 10 whole numbers of days"
	}
	for _, d := range days {
		if d < 1 || d > 365 {
			return "each of reminder_days must be between 1 and 365"
		}
	}
	if escalationDays < 1 || escalationDays > 3650 {
		return "escalation_after_days must be between 1 and 3650"
	}
	if autoRevoke && dueDate == nil {
		return attestationNeedsDueDate
	}
	return ""
}

// The reviewer strategies of an attestation campaign.
const (
	attestationManager      = "manager"
	attestationOwner        = "owner"
	attestationSpecificUser = "specific_user"
)

// rowQuerier is the pool, or the transaction a launch runs in.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// acceptAttestationReviewer refuses a strategy the campaign could not act on
// and writes the answer. reviewerID is read with specific_user only.
func (s *Service) acceptAttestationReviewer(c *gin.Context, q rowQuerier, orgID, campaignType, strategy, reviewerID string) bool {
	refuse := func(why string) bool {
		c.JSON(http.StatusBadRequest, gin.H{"error": why})
		return false
	}
	switch strategy {
	case attestationManager:
		return true
	case attestationOwner:
		if campaignType == "vault_access" || campaignType == "rotation_policy" {
			return refuse("no owner is recorded for what this campaign type reviews: choose manager or specific_user")
		}
		return true
	case attestationSpecificUser:
		const why = "reviewer_id must name an enabled user of this organization who is not external"
		if uuid.Validate(reviewerID) != nil {
			return refuse(why)
		}
		var ok bool
		if err := q.QueryRow(c.Request.Context(),
			`SELECT EXISTS (SELECT 1 FROM users WHERE id = $1::uuid AND org_id = $2 AND enabled AND COALESCE(user_type, '') <> 'external')`,
			reviewerID, orgID).Scan(&ok); err != nil {
			s.logger.Error("could not check an attestation reviewer", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check the reviewer"})
			return false
		}
		if !ok {
			return refuse(why)
		}
		return true
	}
	return refuse("reviewer_strategy must be manager, owner or specific_user")
}

// attestationReviewer picks the reviewer of one item: the picked user, the
// owner the entitlement catalog records for the role, group or application,
// else what resolveItemReviewer finds. Never the subject: nobody reviews their
// own access.
func (s *Service) attestationReviewer(ctx context.Context, q rowQuerier, orgID string, ac AttestationCampaign, subjectUserID, resourceType, resourceID string) (*string, error) {
	switch ac.ReviewerStrategy {
	case attestationSpecificUser:
		if ac.ReviewerID != nil && *ac.ReviewerID != subjectUserID {
			return ac.ReviewerID, nil
		}
	case attestationOwner:
		var owner string
		err := q.QueryRow(ctx,
			`SELECT m.id::text FROM entitlement_metadata em
			   JOIN users m ON m.id = em.owner_id AND m.org_id = em.org_id
			  WHERE em.org_id = $1 AND em.entitlement_type = $2 AND em.entitlement_id::text = $3
			    AND m.enabled AND COALESCE(m.user_type, '') <> 'external' AND m.id::text <> $4`,
			orgID, resourceType, resourceID, subjectUserID).Scan(&owner)
		if err == nil {
			return &owner, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("look up an entitlement's owner: %w", err)
		}
	}
	return s.resolveItemReviewer(ctx, q, orgID, ac.ReviewerStrategy, subjectUserID)
}

// resolveItemReviewer answers the subject user's manager (users.manager_id) for
// the manager strategy, and otherwise, or with no manager who can review, an
// administrator other than the subject: an enabled, internal holder of the admin or
// super_admin role. With none, the item has no reviewer rather than being dropped.
func (s *Service) resolveItemReviewer(ctx context.Context, q rowQuerier, orgID, strategy, subjectUserID string) (*string, error) {
	if strategy == attestationManager && subjectUserID != "" {
		var mgr string
		err := q.QueryRow(ctx,
			`SELECT m.id::text FROM users u
			   JOIN users m ON m.id = u.manager_id AND m.org_id = u.org_id
			  WHERE u.id = $1 AND u.org_id = $2
			    AND m.enabled AND COALESCE(m.user_type, '') <> 'external' AND m.id <> u.id`,
			subjectUserID, orgID,
		).Scan(&mgr)
		if err == nil {
			return &mgr, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("look up a manager: %w", err)
		}
	}
	var admin string
	err := q.QueryRow(ctx,
		`SELECT a.id FROM (`+jitgrant.AdministratorsSQL+`) a(id) WHERE a.id <> $2 LIMIT 1`,
		orgID, subjectUserID,
	).Scan(&admin)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up an administrator: %w", err)
	}
	return &admin, nil
}

// tellAttestationReviewers tells each reviewer of the campaign, or only the one
// given, how many items wait for them. Best-effort: the items stand either way.
func (s *Service) tellAttestationReviewers(ctx context.Context, orgID, campaignID, only string) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT i.reviewer_id::text, ac.name, count(*)
		  FROM attestation_items i
		  JOIN attestation_campaigns ac ON ac.id = i.campaign_id AND ac.org_id = i.org_id
		 WHERE i.campaign_id = $1 AND i.org_id = $2 AND i.decision = 'pending' AND i.reviewer_id IS NOT NULL
		   AND ($3::text = '' OR i.reviewer_id::text = $3::text)
		 GROUP BY 1, 2`, campaignID, orgID, only)
	if err != nil {
		s.logger.Warn("attestation: listing the reviewers to tell failed", zap.Error(err))
		return
	}
	type notice struct {
		Reviewer, Campaign string
		Items              int
	}
	waiting, err := pgx.CollectRows(rows, pgx.RowToStructByPos[notice])
	if err != nil {
		s.logger.Warn("attestation: listing the reviewers to tell failed", zap.Error(err))
		return
	}
	notif := notifications.NewService(s.db, s.logger)
	for _, w := range waiting {
		if err := notif.CreateMultiChannelNotification(ctx, w.Reviewer, orgID, notifications.TypeApprovalPending,
			"An attestation waits for you", pf("Decide %d item(s) of the campaign %s.", w.Items, w.Campaign),
			"/attestation-campaigns", map[string]interface{}{"campaign_id": campaignID}); err != nil {
			s.logger.Warn("attestation: telling a reviewer failed", logsafe.String("user_id", w.Reviewer), zap.Error(err))
		}
	}
}

func (s *Service) handleListAttestationItems(c *gin.Context) {
	reviewer, ok := attestationScope(c)
	if !ok {
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	campaignID := c.Param("id")
	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT ai.id, ai.campaign_id, ai.reviewer_id, COALESCE(r.username, '') as reviewer_name,
		        ai.user_id, COALESCE(u.username, '') as user_name,
		        ai.resource_type, ai.resource_id, ai.resource_name,
		        ai.decision, ai.delegated_to, ai.delegated_at, COALESCE(ai.comments, ''), ai.decided_at, ai.reminded_at, ai.created_at,
		        ai.decided_by::text, COALESCE(d.username, '')
		 FROM attestation_items ai
		 LEFT JOIN users r ON ai.reviewer_id = r.id AND r.org_id = $2
		 LEFT JOIN users u ON ai.user_id = u.id AND u.org_id = $2
		 LEFT JOIN users d ON ai.decided_by = d.id AND d.org_id = $2
		 WHERE ai.campaign_id = $1 AND ai.org_id = $2`+attestationItemOf("$3")+`
		 ORDER BY ai.decision = 'pending' DESC, ai.created_at`, campaignID, org.ID, reviewer)
	if err != nil {
		s.logger.Error("Failed to list attestation items", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list items"})
		return
	}
	defer rows.Close()

	var items []AttestationItem
	for rows.Next() {
		var item AttestationItem
		if err := rows.Scan(&item.ID, &item.CampaignID, &item.ReviewerID, &item.ReviewerName,
			&item.UserID, &item.UserName, &item.ResourceType, &item.ResourceID, &item.ResourceName,
			&item.Decision, &item.DelegatedTo, &item.DelegatedAt, &item.Comments,
			&item.DecidedAt, &item.RemindedAt, &item.CreatedAt,
			&item.DecidedBy, &item.DecidedByName); err != nil {
			s.logger.Error("Failed to read an attestation item", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list items"})
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		s.logger.Error("Failed to list attestation items", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list items"})
		return
	}
	if items == nil {
		items = []AttestationItem{}
	}
	c.JSON(http.StatusOK, gin.H{"data": items})
}

func (s *Service) handleDecideAttestationItem(c *gin.Context) {
	reviewer, ok := attestationScope(c)
	if !ok {
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	campaignID := c.Param("id")
	itemID := c.Param("itemId")

	var req struct {
		Decision string `json:"decision"`
		Comments string `json:"comments"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if req.Decision != "certified" && req.Decision != "revoked" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Decision must be 'certified' or 'revoked'"})
		return
	}

	// THE DECISION AND THE REVOCATION MUST AGREE, so they go in one transaction.
	//
	// They used to be separate, and only the decision was checked: the item was
	// marked decision='revoked' by a statement that returns 500 on failure, and
	// then the access removal below ran with EVERY error discarded. So a
	// reviewer clicked Revoke, the certification recorded that the access was
	// revoked, the campaign counted the item as decided and could auto-complete
	// on it -- and the role, the application assignment or the group membership
	// was still there. In an identity governance product that is the worst
	// available failure: the evidence says the access was removed and it was
	// not.
	//
	// The read that decides WHICH access to tear down had the same defect. A
	// failed read left resourceType empty and both ids nil, so the switch fell
	// through and NOTHING was deleted, with the item still marked revoked.
	ctx := c.Request.Context()
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		s.logger.Error("Failed to begin the attestation decision", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Held until the decision commits, so the due date cannot close the campaign
	// between the two.
	var campaignStatus string
	if err := tx.QueryRow(ctx,
		`SELECT status FROM attestation_campaigns WHERE id = $1 AND org_id = $2 FOR SHARE`, campaignID, org.ID,
	).Scan(&campaignStatus); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.logger.Error("Failed to decide attestation item", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}

	decidedBy := c.GetString("user_id")
	if uuid.Validate(decidedBy) != nil {
		decidedBy = ""
	}
	selfReview := false
	if campaignStatus != "expired" {
		var refused bool
		if selfReview, refused = s.refuseSelfReview(c, tx, org.ID, campaignID, itemID, reviewer, decidedBy); refused {
			return
		}
	}
	tag, err := tx.Exec(ctx,
		`UPDATE attestation_items SET decision = $1, comments = $2, decided_at = NOW(), decided_by = NULLIF($7, '')::uuid
		 WHERE id = $3 AND campaign_id = $4 AND org_id = $5 AND decision = 'pending'`+attestationItemOf("$6"),
		req.Decision, req.Comments, itemID, campaignID, org.ID, reviewer, decidedBy)
	if err != nil {
		s.logger.Error("Failed to decide attestation item", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Item not found or already decided"})
		return
	}
	// Told only to someone who could otherwise decide it; nothing is committed.
	if campaignStatus == "expired" {
		c.JSON(http.StatusConflict, gin.H{"error": "This campaign closed at its due date"})
		return
	}

	// Set when the branch below actually removes access, so the tokens carrying
	// it can be cut AFTER the transaction commits. Redis cannot join a Postgres
	// transaction, and a marker written inside one that later rolls back would
	// log a user out of access they still hold.
	var cutTokensFor string
	var resourceType string
	var userID, resourceID *string
	// The row this reads decides WHICH access a revocation removes, and whose
	// access the audit event names.
	if err := tx.QueryRow(ctx,
		"SELECT resource_type, user_id, resource_id FROM attestation_items WHERE id = $1 AND org_id = $2", itemID, org.ID,
	).Scan(&resourceType, &userID, &resourceID); err != nil {
		s.logger.Error("could not read the item being decided; the decision is not recorded",
			zap.String("item_id", logsafe.Clean(itemID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}
	if req.Decision == "revoked" {
		err := jitgrant.RevokeKeepingAdministrator(ctx, tx, resourceType, userID, resourceID, org.ID)
		if errors.Is(err, jitgrant.ErrLastAdministrator) {
			c.JSON(http.StatusConflict, gin.H{"error": "this would remove the organization's last administrator: make someone else an administrator first"})
			return
		}
		if err != nil {
			s.logger.Error("could not revoke the access a certification refused; the decision is not recorded",
				zap.String("item_id", logsafe.Clean(itemID)),
				zap.String("resource_type", logsafe.Clean(resourceType)), zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke the access"})
			return
		}
		// A certification refusing someone's access is the sibling of an
		// access-review revocation, which cuts tokens -- and this path did
		// not. The row went, the campaign recorded "revoked", and the
		// access token in that browser kept naming the role the enforcement
		// point resolves on every request. The certification said the
		// access was removed while it was still being granted.
		if userID != nil && resourceID != nil && jitgrant.TokenCarries(resourceType) {
			cutTokensFor = *userID
		}
	}

	details := map[string]any{
		"campaign_id": campaignID, "attestation_item_id": itemID,
		"resource_type": resourceType, "resource_id": resourceID, "reason": req.Comments,
	}
	if selfReview {
		details["self_review"] = true
	}
	if err := auditAttestation(ctx, tx, c, org.ID, "attestation."+req.Decision, userID, resourceID, resourceType, details); err != nil {
		s.logger.Error("could not audit an attestation decision; the decision is not recorded",
			logsafe.String("item_id", itemID), logsafe.String("error", err.Error()))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}

	if err := tx.Commit(ctx); err != nil {
		s.logger.Error("could not commit the attestation decision", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return
	}

	s.recordAttestationAction(c, "attestation."+req.Decision, itemID, details)

	// Only now: the revocation is durable, so cutting the tokens cannot log
	// someone out of access a rollback gave back.
	if cutTokensFor != "" {
		s.revokeAfterSever(ctx, cutTokensFor, "attestation.revoked")
		s.claimsChanged(ctx, org.ID, cutTokensFor, "attestation.revoked")
	}

	// Check if all items are decided - auto-complete campaign.
	//
	// The error used to be discarded, and this is the one place in the file
	// where that is not merely a wrong number on a screen: pendingCount stays 0
	// when the query fails, so a campaign whose items are STILL PENDING gets
	// marked completed, stamped with completed_at, and announced as
	// review.completed to whatever evidence pipeline is listening. An access
	// certification closed without the access being certified, with an audit
	// trail saying it was.
	//
	// A count that could not be taken is not zero. It is not a completion.
	var pendingCount int
	if err := s.db.Pool.QueryRow(c.Request.Context(),
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'pending'", campaignID, org.ID,
	).Scan(&pendingCount); err != nil {
		s.logger.Error("could not count pending attestation items; leaving the campaign open",
			logsafe.String("campaign_id", campaignID), zap.Error(err))
		pendingCount = -1
	}
	if pendingCount == 0 {
		// review.completed, at the moment the last item is decided.
		//
		// The event type was declared in internal/webhooks and published by
		// nothing, so an operator whose evidence pipeline waits for "the
		// certification finished" waited for ever. It is sent only when the
		// UPDATE actually moved the campaign: the error was discarded here, and
		// announcing a completion the database refused would be worse than the
		// silence it replaces.
		tag, cerr := s.db.Pool.Exec(c.Request.Context(),
			"UPDATE attestation_campaigns SET status = 'completed', completed_at = NOW() WHERE id = $1 AND org_id = $2 AND status <> 'expired'", campaignID, org.ID)
		switch {
		case cerr != nil:
			s.logger.Error("failed to complete attestation campaign",
				logsafe.String("campaign_id", campaignID), zap.Error(cerr))
		case tag.RowsAffected() > 0 && s.webhookService != nil:
			if perr := s.webhookService.Publish(orgctx.Detached(c.Request.Context()),
				webhooks.EventReviewCompleted, map[string]interface{}{
					"campaign_id": campaignID,
					"kind":        "attestation",
					"actor_id":    c.GetString("user_id"),
				}); perr != nil {
				s.logger.Warn("failed to publish review.completed",
					logsafe.String("campaign_id", campaignID), zap.Error(perr))
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "Decision recorded", "decision": req.Decision})
}

// refuseSelfReview answers 403, and refused, to a caller deciding on their own
// access, unless they are the organization's only administrator; selfReview
// says it is that case. An item whose reviewer of record is its subject moves
// to another administrator, or to nobody. tx holds the item from here on.
func (s *Service) refuseSelfReview(c *gin.Context, tx pgx.Tx, orgID, campaignID, itemID, reviewer, caller string) (selfReview, refused bool) {
	ctx := c.Request.Context()
	fail := func(err error) (bool, bool) {
		s.logger.Error("could not check who an attestation item is about", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update decision"})
		return false, true
	}
	var resourceType, itemReviewer string
	var userID, resourceID *string
	err := tx.QueryRow(ctx,
		`SELECT resource_type, user_id::text, resource_id::text, COALESCE(reviewer_id::text, '') FROM attestation_items
		  WHERE id = $1 AND campaign_id = $2 AND org_id = $3 AND decision = 'pending'`+attestationItemOf("$4")+` FOR UPDATE`,
		itemID, campaignID, orgID, reviewer).Scan(&resourceType, &userID, &resourceID, &itemReviewer)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false // the decision answers 404
	}
	if err != nil {
		return fail(err)
	}
	if userID == nil || !strings.EqualFold(*userID, caller) {
		return false, false
	}
	var isAdministrator, another bool
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE(bool_or(a.id = $2), false), COALESCE(bool_or(a.id <> $2), false)
		   FROM (`+jitgrant.AdministratorsSQL+`) a(id)`, orgID, *userID).Scan(&isAdministrator, &another); err != nil {
		return fail(err)
	}
	if isAdministrator && !another {
		return true, false
	}
	if itemReviewer == *userID {
		to, err := s.resolveItemReviewer(ctx, tx, orgID, "", *userID)
		if err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE attestation_items SET reviewer_id = $1::uuid, delegated_to = NULL, delegated_at = NULL WHERE id = $2 AND org_id = $3`,
			to, itemID, orgID); err != nil {
			return fail(err)
		}
		details := map[string]any{
			"campaign_id": campaignID, "attestation_item_id": itemID, "delegated_to": to,
			"resource_type": resourceType, "resource_id": resourceID, "reason": "the reviewer was the subject of the item",
		}
		if err := auditAttestation(ctx, tx, c, orgID, "attestation.reassigned", userID, resourceID, resourceType, details); err != nil {
			return fail(err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fail(err)
		}
		if to != nil {
			s.tellAttestationReviewers(ctx, orgID, campaignID, *to)
		}
	}
	c.JSON(http.StatusForbidden, gin.H{"error": "you cannot review your own access"})
	return false, true
}

func (s *Service) handleDelegateAttestationItem(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	campaignID := c.Param("id")
	itemID := c.Param("itemId")

	var req struct {
		DelegateTo string `json:"delegate_to"`
		Reason     string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.DelegateTo == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "delegate_to user ID is required"})
		return
	}

	// The delegate becomes the reviewer of record for an access certification
	// item. Nothing checked it: whatever uuid the caller sent was written onto
	// reviewer_id and delegated_to as-is, so an item could be delegated to a
	// user of another organization, to a deleted user, or to a uuid naming
	// nobody. The reviewer's name is read through an org-scoped join, so such an
	// item renders with a blank reviewer, stays 'pending' for ever, and — because
	// a campaign auto-completes only when its pending count reaches zero — one
	// delegation freezes the campaign permanently. resolveItemReviewer already
	// resolves generated reviewers within the org; this is the same rule on the
	// path an administrator drives by hand.
	var delegateID string
	if err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id::text FROM users WHERE id = $1 AND org_id = $2 AND enabled = true AND COALESCE(user_type, '') <> 'external'`,
		req.DelegateTo, org.ID,
	).Scan(&delegateID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "delegate_to must name an enabled user in this organization who is not external"})
		return
	}

	ctx := c.Request.Context()
	fail := func(err error) {
		s.logger.Error("Failed to delegate attestation item", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delegate"})
	}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var resourceType string
	var userID, resourceID *string
	err = tx.QueryRow(ctx,
		`SELECT resource_type, user_id::text, resource_id::text FROM attestation_items
		  WHERE id = $1 AND campaign_id = $2 AND org_id = $3 AND decision = 'pending'
		    AND NOT EXISTS (SELECT 1 FROM attestation_campaigns WHERE id = $2 AND org_id = $3 AND status = 'expired')
		    FOR UPDATE`,
		itemID, campaignID, org.ID).Scan(&resourceType, &userID, &resourceID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Item not found or already decided"})
		return
	}
	if err != nil {
		fail(err)
		return
	}
	// Delegated to the person whose access it is, it goes to another
	// administrator instead, or to nobody.
	to := &delegateID
	if userID != nil && *userID == delegateID {
		if to, err = s.resolveItemReviewer(ctx, tx, org.ID, "", delegateID); err != nil {
			fail(err)
			return
		}
	}
	if _, err := tx.Exec(ctx,
		`UPDATE attestation_items SET reviewer_id = $1::uuid, delegated_to = $1::uuid,
		        delegated_at = CASE WHEN $1::uuid IS NULL THEN NULL ELSE NOW() END
		  WHERE id = $2 AND org_id = $3`, to, itemID, org.ID); err != nil {
		fail(err)
		return
	}
	details := map[string]any{
		"campaign_id": campaignID, "attestation_item_id": itemID, "delegate_to": delegateID, "delegated_to": to,
		"resource_type": resourceType, "resource_id": resourceID, "reason": req.Reason,
	}
	if err := auditAttestation(ctx, tx, c, org.ID, "attestation.delegated", userID, resourceID, resourceType, details); err != nil {
		fail(err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		fail(err)
		return
	}
	s.recordAttestationAction(c, "attestation.delegated", itemID, details)
	if to != nil {
		s.tellAttestationReviewers(c.Request.Context(), org.ID, campaignID, *to)
	}
	c.JSON(http.StatusOK, gin.H{"message": "Item delegated", "reviewer_id": to})
}

// auditAttestation writes, in the transaction that changes the item, who did
// what and why. The target is the person whose access it is, else the resource.
func auditAttestation(ctx context.Context, q jitgrant.Execer, c *gin.Context, orgID, action string,
	userID, resourceID *string, resourceType string, details map[string]any) error {
	target, targetType := userID, "user"
	if target == nil {
		target, targetType = resourceID, resourceType
	}
	body, err := json.Marshal(details)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO audit_events (id, event_type, category, action, outcome, actor_id, actor_ip, target_id, target_type, details, created_at, org_id)
		VALUES (gen_random_uuid(), 'access', 'governance', $1, 'success', $2, $3, $4, $5, $6, NOW(), $7)
	`, action, c.GetString("user_id"), c.ClientIP(), target, targetType, string(body), orgID); err != nil {
		return fmt.Errorf("audit %s: %w", action, err)
	}
	return nil
}

// recordAttestationAction also files the change in the admin audit log, as the
// other admin handlers do. The event auditAttestation wrote stands either way.
func (s *Service) recordAttestationAction(c *gin.Context, action, itemID string, details map[string]any) {
	// RecordAdminAction logs its own failure.
	_ = s.RecordAdminAction(c.Request.Context(), c.GetString("user_id"), c.GetString("email"),
		action, "attestation_item", itemID, "",
		c.ClientIP(), c.Request.UserAgent(), c.GetString("request_id"), nil, details)
}

func (s *Service) handleAttestationProgress(c *gin.Context) {
	reviewer, ok := attestationScope(c)
	if !ok {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	campaignID := c.Param("id")

	// The progress bar. A discarded error here drew 0% complete on a campaign
	// that may be finished, or 100% on one that is not: completionPct is
	// (certified+revoked)/total, and any of the three could be the zero.
	var total, certified, revoked, pending, delegated int
	mine := attestationItemOf("$3")
	q := s.newTileQuery(c.Request.Context())
	q.scan("campaign items", &total,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2"+mine, campaignID, org.ID, reviewer)
	q.scan("certified items", &certified,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'certified'"+mine, campaignID, org.ID, reviewer)
	q.scan("revoked items", &revoked,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'revoked'"+mine, campaignID, org.ID, reviewer)
	q.scan("pending items", &pending,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'pending'"+mine, campaignID, org.ID, reviewer)
	q.scan("delegated items", &delegated,
		"SELECT COUNT(*) FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND delegated_to IS NOT NULL"+mine, campaignID, org.ID, reviewer)
	if q.failed(c) {
		return
	}

	completionPct := 0.0
	if total > 0 {
		completionPct = float64(certified+revoked) / float64(total) * 100
	}

	c.JSON(http.StatusOK, gin.H{
		"total":          total,
		"certified":      certified,
		"revoked":        revoked,
		"pending":        pending,
		"delegated":      delegated,
		"completion_pct": completionPct,
	})
}
