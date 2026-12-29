// Package access — SSH command rules (migration 286, issue #976).
//
// An organization writes rules (block, alert, require approval, allow) that
// are applied to what is typed in a brokered SSH session before it reaches the
// target: in the browser terminal (ws_connect.go) and, through the gate
// (ssh_gate.go), in a Guacamole session. internal/access/sshgate holds the
// matcher and the line guard; this file holds which rules apply to a session,
// what a match does (audit, webhook, sponsor, approval) and the API.
//
// The rules apply to administrators as to everyone else.
package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access/sshgate"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/notifications"
	"github.com/openidx/openidx/internal/webhooks"
)

// sshRulesFor reads the enabled rules that apply to a session on entryID by a
// user holding roles and groups. An empty entryID asks for the rules of every
// entry alone.
func (s *Service) sshRulesFor(ctx context.Context, orgID, entryID string, roles, groups []string) ([]sshgate.Rule, error) {
	if entryID == "" {
		entryID = uuid.Nil.String()
	}
	if roles == nil {
		roles = []string{}
	}
	if groups == nil {
		groups = []string{}
	}
	rows, err := s.db.Pool.Query(ctx, `
		WITH RECURSIVE folders AS (
			SELECT f.id, f.parent_id FROM pam_folders f
			  JOIN pam_entries e ON e.folder_id = f.id AND e.org_id = f.org_id
			 WHERE e.id = $2::uuid AND e.org_id = $1
			UNION
			SELECT p.id, p.parent_id FROM pam_folders p
			  JOIN folders c ON p.id = c.parent_id
			 WHERE p.org_id = $1
		)
		SELECT r.id::text, r.name, r.match_type, r.pattern, r.action, r.priority
		  FROM ssh_command_rules r
		 WHERE r.org_id = $1 AND r.enabled
		   AND (r.scope_type = 'all'
		     OR (r.scope_type = 'entry' AND r.scope_value = $2::uuid::text)
		     OR (r.scope_type = 'folder' AND r.scope_value IN (SELECT id::text FROM folders))
		     OR (r.scope_type = 'tag' AND EXISTS (SELECT 1 FROM pam_entries e
		          WHERE e.id = $2::uuid AND e.org_id = $1 AND r.scope_value = ANY(e.tags))))
		   AND (r.subject_type = ''
		     OR (r.subject_type = 'role' AND r.subject_value = ANY($3::text[]))
		     OR (r.subject_type = 'group' AND r.subject_value = ANY($4::text[])))
		 ORDER BY r.priority, r.id`, orgID, entryID, roles, groups)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sshgate.Rule
	for rows.Next() {
		var r sshgate.Rule
		if err := rows.Scan(&r.ID, &r.Name, &r.MatchType, &r.Pattern, &r.Action, &r.Priority); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// sshCommandRules is sshRulesFor for one user, their groups read live.
func (s *Service) sshCommandRules(ctx context.Context, orgID, entryID, userID string, roles []string) ([]sshgate.Rule, error) {
	groups, err := s.userGroupIDs(ctx, orgID, userID)
	if err != nil {
		return nil, fmt.Errorf("read the user's groups: %w", err)
	}
	return s.sshRulesFor(ctx, orgID, entryID, roles, groups)
}

// sshControl is what the guard of one session asks of the service.
type sshControl struct {
	s         *Service
	org       orgctx.Org
	entryID   string
	entryName string
	userID    string
	roles     []string
	sessionID string
	clientIP  string
}

func (s *Service) newSSHControl(org orgctx.Org, entry *pamLaunchEntry, userID string, roles []string, sessionID, clientIP string) *sshControl {
	return &sshControl{s: s, org: org, entryID: entry.ID, entryName: entry.Name, userID: userID,
		roles: append([]string(nil), roles...), sessionID: sessionID, clientIP: clientIP}
}

func (c *sshControl) ctx() context.Context {
	return orgctx.With(context.Background(), c.org)
}

// Policy reads the rules at each command, so that a rule added or switched off
// applies to sessions already under rules.
func (c *sshControl) Policy(ctx context.Context) (*sshgate.Policy, error) {
	ctx, cancel := context.WithTimeout(orgctx.With(ctx, c.org), 5*time.Second)
	defer cancel()
	rules, err := c.s.sshCommandRules(ctx, c.org.ID, c.entryID, c.userID, c.roles)
	if err == nil {
		var p *sshgate.Policy
		if p, err = sshgate.NewPolicy(rules); err == nil {
			return p, nil
		}
	}
	c.s.logger.Warn("ssh command rules could not be read; the command is blocked",
		logsafe.String("session_id", c.sessionID), zap.Error(err))
	return nil, err
}

// sshApprovalPoll is how often a held command reads its decision. A variable
// so a test can shorten it.
var sshApprovalPoll = 500 * time.Millisecond

func (s *Service) sshApprovalTimeout() time.Duration {
	if s.config != nil && s.config.PAMSSHApprovalTimeoutSeconds > 0 {
		return time.Duration(s.config.PAMSSHApprovalTimeoutSeconds) * time.Second
	}
	return 2 * time.Minute
}

// Approve files the held line as a command approval and waits for it. Anything
// but an approval in time is a refusal.
func (c *sshControl) Approve(ctx context.Context, m sshgate.Match) bool {
	wait := c.s.sshApprovalTimeout()
	var id string
	if err := c.s.db.Pool.QueryRow(c.ctx(), `
		INSERT INTO ssh_command_approvals (org_id, session_id, entry_id, requester_id, rule_name, command, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
		c.org.ID, c.sessionID, c.entryID, c.userID, m.Rule.Name, m.Line, time.Now().Add(wait)).Scan(&id); err != nil {
		c.s.logger.Error("ssh command approval could not be filed", zap.Error(err))
		return false
	}
	go c.notifyApprovers(id, m)

	// close ends a request nobody decided, and reports whether an approval
	// landed first.
	closeAs := func(status string) bool {
		var now string
		err := c.s.db.Pool.QueryRow(c.ctx(), `
			UPDATE ssh_command_approvals
			   SET status = CASE WHEN status = 'pending' THEN $1 ELSE status END
			 WHERE id = $2 AND org_id = $3 RETURNING status`, status, id, c.org.ID).Scan(&now)
		return err == nil && now == "approved"
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(sshApprovalPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			closeAs("cancelled")
			return false
		case <-deadline.C:
			return closeAs("expired")
		case <-tick.C:
			var status string
			err := c.s.db.Pool.QueryRow(c.ctx(),
				`SELECT status FROM ssh_command_approvals WHERE id = $1 AND org_id = $2`, id, c.org.ID).Scan(&status)
			if err != nil {
				c.s.logger.Warn("ssh command approval could not be read; checking again", zap.Error(err))
				continue
			}
			if status != "pending" {
				return status == "approved"
			}
		}
	}
}

// sponsor is the session user's sponsor, when the user is external.
func (c *sshControl) sponsor(ctx context.Context) string {
	acct, err := externalid.Load(ctx, c.s.db.Pool, c.org.ID, c.userID)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			c.s.logger.Warn("ssh command rules: could not read the session user's account", zap.Error(err))
		}
		return ""
	}
	if !acct.External() {
		return ""
	}
	return acct.SponsorUserID
}

func (c *sshControl) who(ctx context.Context) string {
	var who string
	if err := c.s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(NULLIF(email, ''), username) FROM users WHERE id = $1::uuid AND org_id = $2`,
		c.userID, c.org.ID).Scan(&who); err != nil {
		return c.userID
	}
	return who
}

// notifyApprovers tells the organization's administrators, and the sponsor of
// an external user, that a command waits. An external user's command is
// approved by the sponsor only, so the administrators are told of it too but
// can only deny it.
func (c *sshControl) notifyApprovers(approvalID string, m sshgate.Match) {
	ctx := c.ctx()
	sponsor := c.sponsor(ctx)
	rows, err := c.s.db.Pool.Query(ctx, `
		SELECT DISTINCT ur.user_id::text FROM user_roles ur
		  JOIN roles r ON r.id = ur.role_id AND r.org_id = ur.org_id
		 WHERE ur.org_id = $1 AND r.name IN ('admin', 'super_admin') AND ur.user_id <> $2::uuid
		 LIMIT 50`, c.org.ID, c.userID)
	to := map[string]string{}
	if err != nil {
		c.s.logger.Warn("ssh command approval: could not list the approvers", zap.Error(err))
	} else {
		defer rows.Close()
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				to[id] = notifications.TypeApprovalPending
			}
		}
		rows.Close()
	}
	if sponsor != "" {
		to[sponsor] = notifications.TypeSponsoredAccess
	}
	body := fmt.Sprintf("%s asks to run a command on %s: %s", c.who(ctx), c.entryName, m.Line)
	svc := notifications.NewService(c.s.db, c.s.logger)
	for id, kind := range to {
		if err := svc.CreateMultiChannelNotification(ctx, id, c.org.ID, kind, "A command is waiting for approval", body, "",
			map[string]interface{}{"approval_id": approvalID, "entry_id": c.entryID, "session_id": c.sessionID,
				"user_id": c.userID, "kind": "ssh_command_approval"}); err != nil {
			c.s.logger.Warn("ssh command approval: notifying an approver failed", zap.Error(err))
		}
	}
}

// Report writes the audit event of a matched command, publishes it and tells
// the sponsor, without holding the session up.
func (c *sshControl) Report(m sshgate.Match) {
	go func() {
		ctx := c.ctx()
		outcome := "success"
		if m.Outcome != sshgate.OutcomeAlerted && m.Outcome != sshgate.OutcomeApproved {
			outcome = "failure"
		}
		command := m.Command
		if command == "" {
			command = "(not shown: the input was not echoed)"
		}
		c.s.postAuditEvent(c.org.Slug, map[string]interface{}{
			"event_type": "authorization", "category": "access_proxy",
			"action": "pam.command_policy", "outcome": outcome,
			"actor_id": c.userID, "actor_type": "user", "actor_ip": c.clientIP,
			"target_id": c.entryID, "target_type": "pam_entry",
			"timestamp": time.Now().Format(time.RFC3339),
			"details": map[string]interface{}{
				"rule_id": m.Rule.ID, "rule_name": m.Rule.Name, "rule_action": string(m.Action),
				"result": m.Outcome, "entry_id": c.entryID, "user_id": c.userID,
				"session_id": c.sessionID, "command": command,
			},
		})
		// The webhook leaves the install, so it carries no command text.
		c.s.publishPamEvent(c.org.ID, webhooks.EventPamCommandPolicy, map[string]interface{}{
			"session_id": c.sessionID, "entry_id": c.entryID, "entry_name": c.entryName, "user_id": c.userID,
			"rule_id": m.Rule.ID, "rule_name": m.Rule.Name, "rule_action": string(m.Action), "result": m.Outcome,
		})
		sponsor := c.sponsor(ctx)
		if sponsor == "" {
			return
		}
		if err := notifications.NewService(c.s.db, c.s.logger).CreateMultiChannelNotification(ctx, sponsor, c.org.ID,
			notifications.TypeSponsoredAccess, "A vendor user's command matched a command rule",
			fmt.Sprintf("%s on %s: rule %q, result %s: %s", c.who(ctx), c.entryName, m.Rule.Name, m.Outcome, command), "",
			map[string]interface{}{"session_id": c.sessionID, "entry_id": c.entryID, "user_id": c.userID,
				"kind": "ssh_command_matched"}); err != nil {
			c.s.logger.Warn("ssh command rules: notifying the sponsor failed", zap.Error(err))
		}
	}()
}

// ---- Rules API ----

// SSHCommandRule is one row of ssh_command_rules.
type SSHCommandRule struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ScopeType    string `json:"scope_type"`
	ScopeValue   string `json:"scope_value"`
	SubjectType  string `json:"subject_type"`
	SubjectValue string `json:"subject_value"`
	MatchType    string `json:"match_type"`
	Pattern      string `json:"pattern"`
	Action       string `json:"action"`
	Priority     int    `json:"priority"`
	Enabled      bool   `json:"enabled"`
}

const sshRuleColumns = `id::text, name, scope_type, scope_value, subject_type, subject_value,
	match_type, pattern, action, priority, enabled`

func scanSSHRule(row pgx.Row) (SSHCommandRule, error) {
	var r SSHCommandRule
	err := row.Scan(&r.ID, &r.Name, &r.ScopeType, &r.ScopeValue, &r.SubjectType, &r.SubjectValue,
		&r.MatchType, &r.Pattern, &r.Action, &r.Priority, &r.Enabled)
	return r, err
}

// validate checks a rule as written; what it names is checked against the
// organization by sshRuleTargetExists.
func (r *SSHCommandRule) validate() string {
	r.Name, r.ScopeValue, r.SubjectValue = strings.TrimSpace(r.Name), strings.TrimSpace(r.ScopeValue), strings.TrimSpace(r.SubjectValue)
	if r.ScopeType == "" {
		r.ScopeType = "all"
	}
	switch {
	case r.Name == "" || len(r.Name) > 120:
		return "name is required, up to 120 characters"
	case r.Priority < 0 || r.Priority > 100000:
		return "priority must be between 0 and 100000"
	case len(r.ScopeValue) > 200 || len(r.SubjectValue) > 200:
		return "scope_value and subject_value are up to 200 characters"
	}
	switch r.ScopeType {
	case "all":
		r.ScopeValue = ""
	case "entry", "folder":
		id, err := uuid.Parse(r.ScopeValue)
		if err != nil {
			return "scope_value must be the id of the entry or folder"
		}
		// Stored as the database writes ids, which is what it is compared to.
		r.ScopeValue = id.String()
	case "tag":
		if r.ScopeValue == "" {
			return "scope_value must name the tag"
		}
	default:
		return "scope_type must be all, entry, folder or tag"
	}
	switch r.SubjectType {
	case "":
		r.SubjectValue = ""
	case "role":
		if r.SubjectValue == "" {
			return "subject_value must name the role"
		}
	case "group":
		id, err := uuid.Parse(r.SubjectValue)
		if err != nil {
			return "subject_value must be the id of the group"
		}
		r.SubjectValue = id.String()
	default:
		return "subject_type must be empty, role or group"
	}
	if err := sshgate.CompileRule(sshgate.Rule{MatchType: r.MatchType, Pattern: r.Pattern, Action: sshgate.Action(r.Action)}); err != nil {
		return err.Error()
	}
	return ""
}

// sshRuleTargetExists refuses a rule aimed at something this organization does
// not have: it would read as a control and match no session.
func (s *Service) sshRuleTargetExists(ctx context.Context, orgID string, r SSHCommandRule) (string, error) {
	check := func(query, value, message string) (string, error) {
		var found bool
		if err := s.db.Pool.QueryRow(ctx, query, value, orgID).Scan(&found); err != nil {
			return "", err
		}
		if !found {
			return message, nil
		}
		return "", nil
	}
	var msg string
	var err error
	switch r.ScopeType {
	case "entry":
		msg, err = check(`SELECT EXISTS (SELECT 1 FROM pam_entries WHERE id = $1::uuid AND org_id = $2)`, r.ScopeValue, "no such entry")
	case "folder":
		msg, err = check(`SELECT EXISTS (SELECT 1 FROM pam_folders WHERE id = $1::uuid AND org_id = $2)`, r.ScopeValue, "no such folder")
	}
	if msg != "" || err != nil {
		return msg, err
	}
	switch r.SubjectType {
	case "role":
		return check(`SELECT EXISTS (SELECT 1 FROM roles WHERE name = $1 AND org_id = $2)`, r.SubjectValue, "no such role")
	case "group":
		return check(`SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1::uuid AND org_id = $2)`, r.SubjectValue, "no such group")
	}
	return "", nil
}

// sshGateStatus says on which paths a launch of an entry with rules can be
// enforced; on the others it is refused.
func (s *Service) sshGateStatus() gin.H {
	direct := s.sshGate != nil && s.config.PAMSSHGateAdvertisedAddr != "" &&
		s.guacamoleClient != nil && s.guacamoleClient.perUserIdentities
	ziti := s.sshGate != nil && s.config.PAMSSHGateZitiAdvertisedAddr != "" &&
		s.guacamoleZitiClient != nil && s.guacamoleZitiClient.perUserIdentities
	return gin.H{"browser_terminal": true, "guacamole": direct, "guacamole_ziti": ziti}
}

// handleListSSHCommandRules — GET /pam/command-rules (admin).
func (s *Service) handleListSSHCommandRules(c *gin.Context) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT `+sshRuleColumns+` FROM ssh_command_rules WHERE org_id = $1 ORDER BY priority, id`, org.ID)
	if err != nil {
		s.logger.Error("list ssh command rules failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command rules"})
		return
	}
	defer rows.Close()
	rules := []SSHCommandRule{}
	for rows.Next() {
		r, err := scanSSHRule(rows)
		if err != nil {
			s.logger.Error("list ssh command rules failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command rules"})
			return
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		s.logger.Error("list ssh command rules failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command rules"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"rules": rules, "enforced_on": s.sshGateStatus()})
}

// bindSSHRule reads and checks a rule from the request.
func (s *Service) bindSSHRule(c *gin.Context, orgID string) (SSHCommandRule, bool) {
	r := SSHCommandRule{Priority: 100, Enabled: true}
	if err := c.ShouldBindJSON(&r); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return r, false
	}
	if msg := r.validate(); msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return r, false
	}
	msg, err := s.sshRuleTargetExists(c.Request.Context(), orgID, r)
	if err != nil {
		s.logger.Error("check ssh command rule failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check the rule"})
		return r, false
	}
	if msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return r, false
	}
	return r, true
}

// handleCreateSSHCommandRule — POST /pam/command-rules (admin).
func (s *Service) handleCreateSSHCommandRule(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	r, ok := s.bindSSHRule(c, org.ID)
	if !ok {
		return
	}
	var n int
	if err := s.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM ssh_command_rules WHERE org_id = $1`, org.ID).Scan(&n); err != nil {
		s.logger.Error("count ssh command rules failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create the rule"})
		return
	}
	if n >= sshgate.MaxRules {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("at most %d command rules", sshgate.MaxRules)})
		return
	}
	saved, err := scanSSHRule(s.db.Pool.QueryRow(ctx, `
		INSERT INTO ssh_command_rules (org_id, name, scope_type, scope_value, subject_type, subject_value,
		                               match_type, pattern, action, priority, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12,'')::uuid)
		RETURNING `+sshRuleColumns,
		org.ID, r.Name, r.ScopeType, r.ScopeValue, r.SubjectType, r.SubjectValue,
		r.MatchType, r.Pattern, r.Action, r.Priority, r.Enabled, c.GetString("user_id")))
	if err != nil {
		s.logger.Error("create ssh command rule failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create the rule"})
		return
	}
	s.logAuditEvent(c, "pam.command_rule_created", saved.ID, "ssh_command_rule", map[string]interface{}{"rule": saved})
	c.JSON(http.StatusCreated, saved)
}

// handleUpdateSSHCommandRule — PUT /pam/command-rules/:id (admin).
func (s *Service) handleUpdateSSHCommandRule(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	id := c.Param("id")
	if _, err := uuid.Parse(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	r, ok := s.bindSSHRule(c, org.ID)
	if !ok {
		return
	}
	saved, err := scanSSHRule(s.db.Pool.QueryRow(ctx, `
		UPDATE ssh_command_rules
		   SET name = $3, scope_type = $4, scope_value = $5, subject_type = $6, subject_value = $7,
		       match_type = $8, pattern = $9, action = $10, priority = $11, enabled = $12, updated_at = NOW()
		 WHERE id = $1 AND org_id = $2
		RETURNING `+sshRuleColumns,
		id, org.ID, r.Name, r.ScopeType, r.ScopeValue, r.SubjectType, r.SubjectValue,
		r.MatchType, r.Pattern, r.Action, r.Priority, r.Enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	if err != nil {
		s.logger.Error("update ssh command rule failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update the rule"})
		return
	}
	s.logAuditEvent(c, "pam.command_rule_updated", saved.ID, "ssh_command_rule", map[string]interface{}{"rule": saved})
	c.JSON(http.StatusOK, saved)
}

// handleDeleteSSHCommandRule — DELETE /pam/command-rules/:id (admin).
func (s *Service) handleDeleteSSHCommandRule(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	id := c.Param("id")
	if _, err := uuid.Parse(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	tag, err := s.db.Pool.Exec(ctx, `DELETE FROM ssh_command_rules WHERE id = $1 AND org_id = $2`, id, org.ID)
	if err != nil {
		s.logger.Error("delete ssh command rule failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete the rule"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	s.logAuditEvent(c, "pam.command_rule_deleted", id, "ssh_command_rule", nil)
	c.JSON(http.StatusOK, gin.H{"id": id, "deleted": true})
}

// handleTestSSHCommandRules — POST /pam/command-rules/test (admin): what the
// saved rules say about a command, by the matcher sessions use.
func (s *Service) handleTestSSHCommandRules(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	var req struct {
		Command string `json:"command"`
		EntryID string `json:"entry_id"`
		Role    string `json:"role"`
		GroupID string `json:"group_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Command) == "" || len(req.Command) > sshgate.MaxLineLen {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command is required"})
		return
	}
	if req.EntryID != "" {
		if _, err := uuid.Parse(req.EntryID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "entry_id must be an id"})
			return
		}
	}
	rules, err := s.sshRulesFor(ctx, org.ID, req.EntryID, []string{req.Role}, []string{req.GroupID})
	var policy *sshgate.Policy
	if err == nil {
		policy, err = sshgate.NewPolicy(rules)
	}
	if err != nil {
		s.logger.Error("test ssh command rules failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read the command rules"})
		return
	}
	res := policy.Check(req.Command)
	c.JSON(http.StatusOK, gin.H{
		"action": res.Action, "rule_id": res.Rule.ID, "rule_name": res.Rule.Name,
		"matched_command": res.Command, "rules_considered": len(rules),
	})
}

// ---- Command approvals ----

// SSHCommandApproval is one held command waiting for a decision.
type SSHCommandApproval struct {
	ID          string    `json:"id"`
	EntryID     string    `json:"entry_id"`
	EntryName   string    `json:"entry_name"`
	SessionID   string    `json:"session_id"`
	RequesterID string    `json:"requester_id"`
	Requester   string    `json:"requester"`
	External    bool      `json:"external"`
	RuleName    string    `json:"rule_name"`
	Command     string    `json:"command"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// listSSHCommandApprovals answers the pending, unexpired approvals: all of the
// organization's, or with sponsorID set, those of the external users it names.
func (s *Service) listSSHCommandApprovals(c *gin.Context, sponsorOnly bool) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	query := `
		SELECT a.id::text, a.entry_id::text, COALESCE(e.name, ''), a.session_id::text, a.requester_id::text,
		       COALESCE(NULLIF(u.email, ''), u.username, ''), COALESCE(u.user_type, '') = 'external',
		       a.rule_name, a.command, a.expires_at, a.created_at
		  FROM ssh_command_approvals a
		  LEFT JOIN pam_entries e ON e.id = a.entry_id AND e.org_id = a.org_id
		  LEFT JOIN users u ON u.id = a.requester_id AND u.org_id = a.org_id
		 WHERE a.org_id = $1 AND a.status = 'pending' AND a.expires_at > NOW()`
	args := []interface{}{org.ID}
	if sponsorOnly {
		query += ` AND u.user_type = 'external' AND u.sponsor_user_id = NULLIF($2,'')::uuid`
		args = append(args, c.GetString("user_id"))
	}
	rows, err := s.db.Pool.Query(ctx, query+` ORDER BY a.created_at`, args...)
	if err != nil {
		s.logger.Error("list ssh command approvals failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command approvals"})
		return
	}
	defer rows.Close()
	out := []SSHCommandApproval{}
	for rows.Next() {
		var a SSHCommandApproval
		if err := rows.Scan(&a.ID, &a.EntryID, &a.EntryName, &a.SessionID, &a.RequesterID, &a.Requester, &a.External,
			&a.RuleName, &a.Command, &a.ExpiresAt, &a.CreatedAt); err != nil {
			s.logger.Error("list ssh command approvals failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command approvals"})
			return
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		s.logger.Error("list ssh command approvals failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list command approvals"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"approvals": out})
}

// decideSSHCommandApproval approves or denies a held command. As for a launch
// approval: nobody approves their own, and an external user's is approved by
// their sponsor alone.
func (s *Service) decideSSHCommandApproval(c *gin.Context, status string, asSponsor bool) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	id, approver := c.Param("id"), c.GetString("user_id")
	if _, err := uuid.Parse(id); err != nil || approver == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "approval not found or not pending"})
		return
	}
	guard := ""
	if status == "approved" {
		guard = ` AND a.requester_id <> $2::uuid
		  AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = a.requester_id AND u.org_id = a.org_id
		                    AND u.user_type = 'external' AND u.sponsor_user_id IS DISTINCT FROM $2::uuid)`
	}
	if asSponsor {
		guard += ` AND EXISTS (SELECT 1 FROM users u WHERE u.id = a.requester_id AND u.org_id = a.org_id
		                        AND u.user_type = 'external' AND u.sponsor_user_id = $2::uuid)`
	}
	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE ssh_command_approvals a SET status = $1, approver_id = $2::uuid, decided_at = NOW()
		  WHERE a.id = $3 AND a.org_id = $4 AND a.status = 'pending' AND a.expires_at > NOW()`+guard,
		status, approver, id, org.ID)
	if err != nil {
		s.logger.Error("decide ssh command approval failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decide"})
		return
	}
	if tag.RowsAffected() == 0 {
		var requester string
		if !asSponsor && s.db.Pool.QueryRow(ctx, `SELECT requester_id::text FROM ssh_command_approvals
			  WHERE id = $1 AND org_id = $2 AND status = 'pending' AND expires_at > NOW()`, id, org.ID).Scan(&requester) == nil {
			msg := "an external user's command is approved by their sponsor"
			if requester == approver {
				msg = "you cannot approve your own command (four-eyes)"
			}
			c.JSON(http.StatusForbidden, gin.H{"error": msg})
			return
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "approval not found or not pending"})
		return
	}
	as := "administrator"
	if asSponsor {
		as = "sponsor"
	}
	s.logAuditEvent(c, "pam.command_approval_"+status, id, "ssh_command_approval",
		map[string]interface{}{"approval_id": id, "approver_id": approver, "as": as})
	c.JSON(http.StatusOK, gin.H{"id": id, "status": status})
}

func (s *Service) handleListSSHCommandApprovals(c *gin.Context) {
	s.listSSHCommandApprovals(c, false)
}

func (s *Service) handleListSponsoredSSHCommandApprovals(c *gin.Context) {
	s.listSSHCommandApprovals(c, true)
}

func (s *Service) handleApproveSSHCommand(c *gin.Context) {
	s.decideSSHCommandApproval(c, "approved", false)
}

func (s *Service) handleDenySSHCommand(c *gin.Context) {
	s.decideSSHCommandApproval(c, "denied", false)
}

func (s *Service) handleSponsorApproveSSHCommand(c *gin.Context) {
	s.decideSSHCommandApproval(c, "approved", true)
}

func (s *Service) handleSponsorDenySSHCommand(c *gin.Context) {
	s.decideSSHCommandApproval(c, "denied", true)
}
