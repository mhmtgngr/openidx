package governance

// The vendor access review (#975): a review of type vendor_access lists every
// live grant an external identity holds, one item per identity and target.
//
//   - Each item is decided by the identity's sponsor (review_items.reviewer_id)
//     when the review names no reviewer of its own, and by an administrator
//     when the identity has no sponsor who can sign in. No external user
//     decides anything in such a review.
//   - A revoke ends the grant where it is enforced, in the reviewer's
//     transaction: the assignment, grant or membership row, the overlay
//     attribute it carried and the refresh tokens issued for it. The sessions
//     that rest on it end as they do for every revocation.
//   - A target opened to a vendor on a closed list is an item too, decided by
//     the vendor organization's default sponsor. Revoking it closes the target,
//     takes it off the vendor's open engagements and ends what each of the
//     vendor's users holds on it directly. A group or a role that opens it too
//     is an item of its own.
//   - At the deadline, a campaign with auto_revoke revokes what nobody decided.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/notifications"
)

// ReviewTypeVendorAccess is the review of what external identities hold.
const ReviewTypeVendorAccess ReviewType = "vendor_access"

// reviewerStrategySponsor sends each item of a vendor access review to the
// identity's sponsor. It means nothing for another type of review.
const reviewerStrategySponsor = "sponsor"

// decisionRefusal is what a review does not take: a decision when it is not
// open, on a revoked item or with a value a review does not know, keeping the
// caller's own access, and completion while items are undecided.
type decisionRefusal string

func (e decisionRefusal) Error() string { return string(e) }

const (
	errReviewClosed   = decisionRefusal("this review no longer takes decisions")
	errItemRevoked    = decisionRefusal("a revoked item is final: grant the access again instead")
	errDecisionValue  = decisionRefusal("the decision must be approved, revoked or flagged")
	errUndecidedItems = decisionRefusal("every item must be decided before the review is completed")

	errSelfReview        = decisionRefusal("you cannot review your own access")
	errLastAdministrator = decisionRefusal("this would leave the organization without an administrator: make someone else an administrator first")
)

// checkReviewDecision refuses a decision on a review that is not in progress,
// and a value that decides nothing, which would keep the item out of the
// deadline's auto-revoke; it reports whether the review is a vendor access one.
// The review row stays locked, so neither an administrator nor the deadline
// sweep closes it while the decision is written.
func checkReviewDecision(ctx context.Context, tx pgx.Tx, orgID, reviewID string, decision ReviewDecision) (bool, error) {
	var status, reviewType string
	err := tx.QueryRow(ctx, `SELECT status, type FROM access_reviews WHERE id = $1 AND org_id = $2 FOR SHARE`,
		reviewID, orgID).Scan(&status, &reviewType)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, errReviewClosed
	}
	if err != nil {
		return false, fmt.Errorf("load review %s for a decision: %w", reviewID, err)
	}
	vendor := ReviewType(reviewType) == ReviewTypeVendorAccess
	if ReviewStatus(status) != ReviewStatusInProgress {
		return vendor, errReviewClosed
	}
	switch decision {
	case ReviewDecisionApproved, ReviewDecisionRevoked, ReviewDecisionFlagged:
		return vendor, nil
	}
	return vendor, errDecisionValue
}

// refuseSelfReview refuses, with errSelfReview, a decision that keeps the
// decider's own access; revoking it is always open to them. The organization's
// only administrator may keep it, and the audit event written here marks that.
// tx holds the item from here on.
func refuseSelfReview(ctx context.Context, tx pgx.Tx, orgID, reviewID, itemID string, decision ReviewDecision, decidedBy string) error {
	if decision == ReviewDecisionRevoked {
		return nil
	}
	var userID, resourceType, resourceID string
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(user_id::text, ''), resource_type, COALESCE(resource_id::text, '') FROM review_items
		 WHERE id = $1 AND review_id = $2 AND org_id = $3 AND decision IS DISTINCT FROM 'revoked' FOR UPDATE`,
		itemID, reviewID, orgID).Scan(&userID, &resourceType, &resourceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // the decision finds nothing to write
	}
	if err != nil {
		return fmt.Errorf("load review item %s: %w", itemID, err)
	}
	if userID == "" || !strings.EqualFold(userID, decidedBy) {
		return nil
	}
	only, err := jitgrant.OnlyAdministrator(ctx, tx, orgID, userID)
	if err != nil {
		return fmt.Errorf("look for another administrator: %w", err)
	}
	if !only {
		return errSelfReview
	}
	details, _ := json.Marshal(map[string]any{
		"review_item_id": itemID, "resource_type": resourceType, "resource_id": resourceID, "self_review": true,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (id, event_type, category, action, outcome, actor_id, actor_ip, target_id, target_type, details, created_at, org_id)
		VALUES (gen_random_uuid(), 'access', 'governance', $1, 'success', $2, '0.0.0.0', $3, 'user', $4, NOW(), $5)
	`, "access_review."+string(decision), decidedBy, userID, string(details), orgID); err != nil {
		return fmt.Errorf("audit the self-review of item %s: %w", itemID, err)
	}
	return nil
}

// itemRevoked reports whether the item is revoked, by a reviewer or by the
// deadline: the access is gone, so no later decision may say otherwise.
func itemRevoked(ctx context.Context, tx pgx.Tx, orgID, reviewID, itemID string) (bool, error) {
	var gone bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM review_items
		WHERE id = $1 AND review_id = $2 AND org_id = $3 AND decision = 'revoked')`,
		itemID, reviewID, orgID).Scan(&gone)
	return gone, err
}

// itemReviewedBy is true when parameter param is the reviewer of review_items
// row alias: the item's own reviewer, except that an identity's item of a
// vendor access review is its sponsor of today, so a sponsor who handed the
// identity over no longer decides it.
func itemReviewedBy(alias, param string) string {
	return `(` + alias + `.reviewer_id IS NOT NULL AND ` + param + ` = CASE
		WHEN ` + alias + `.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM access_reviews rv
			WHERE rv.id = ` + alias + `.review_id AND rv.org_id = ` + alias + `.org_id AND rv.type = 'vendor_access')
		THEN ` + alias + `.reviewer_id::text
		ELSE (SELECT sp.sponsor_user_id::text FROM users sp WHERE sp.id = ` + alias + `.user_id AND sp.org_id = ` + alias + `.org_id) END)`
}

// campaignRefusal is a campaign the vendor access review cannot run as given.
type campaignRefusal string

func (e campaignRefusal) Error() string { return string(e) }

// normalizeVendorCampaign fills a vendor access campaign's defaults (quarterly,
// reviewed by each sponsor) and refuses a setting the review would not
// act on. A campaign of another type may not ask for sponsors, and one that
// names its reviewer must name someone who can review.
func (s *Service) normalizeVendorCampaign(ctx context.Context, orgID string, c *ScheduledCampaign) error {
	if ReviewType(c.Type) != ReviewTypeVendorAccess {
		if c.ReviewerStrategy == reviewerStrategySponsor {
			return campaignRefusal("the sponsor reviewer strategy is for vendor access campaigns")
		}
		if c.ReviewerStrategy != reviewerStrategySpecificUser {
			return nil
		}
		return s.checkCampaignReviewer(ctx, orgID, c)
	}
	switch c.Schedule {
	case "":
		c.Schedule = "quarterly"
	case "once", "quarterly", "semi_annual", "annual":
	default:
		return campaignRefusal("schedule must be once, quarterly, semi_annual or annual")
	}
	switch c.ReviewerStrategy {
	case "", reviewerStrategySponsor:
		c.ReviewerStrategy, c.ReviewerID, c.ReviewerRole = reviewerStrategySponsor, nil, nil
	case reviewerStrategySpecificUser:
		return s.checkCampaignReviewer(ctx, orgID, c)
	default:
		return campaignRefusal("a vendor access campaign is reviewed by sponsor or specific_user")
	}
	return nil
}

// checkCampaignReviewer refuses a specific_user campaign whose reviewer is
// missing or could not review.
func (s *Service) checkCampaignReviewer(ctx context.Context, orgID string, c *ScheduledCampaign) error {
	if c.ReviewerID == nil || uuid.Validate(*c.ReviewerID) != nil {
		return campaignRefusal("reviewer_id is required for a specific reviewer")
	}
	var ok bool
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE id = $1::uuid AND org_id = $2 AND enabled AND COALESCE(user_type, '') <> 'external')`,
		*c.ReviewerID, orgID).Scan(&ok); err != nil {
		return fmt.Errorf("check the campaign reviewer: %w", err)
	}
	if !ok {
		return campaignRefusal("the reviewer must be an enabled user of this organization who is not external")
	}
	return nil
}

// vendorGrantsSQL lists every live grant of the organization's ($1) external
// identities into review $2; $3 sends each item to its sponsor. An account
// that is expired or disabled never comes back, so it holds nothing to review;
// a suspended one can be reactivated, so it is listed. $4 is the role type.
const vendorGrantsSQL = `
	WITH ext AS (
		SELECT u.id, sp.id AS sponsor
		  FROM users u
		  LEFT JOIN users sp ON sp.id = u.sponsor_user_id AND sp.org_id = u.org_id
		       AND sp.enabled AND COALESCE(sp.user_type, '') <> 'external'
		 WHERE u.org_id = $1::uuid AND u.user_type = 'external'
		   AND COALESCE(u.account_status, '') NOT IN ('expired', 'disabled')),
	grants AS (
		SELECT x.id AS user_id, x.sponsor, 'application' AS kind, a.id::text AS rid, a.name::text AS name
		  FROM ext x
		  JOIN user_application_assignments g ON g.user_id = x.id AND g.org_id = $1::uuid
		       AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  JOIN applications a ON a.id = g.application_id AND a.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'pam_entry', e.id::text, e.name::text
		  FROM ext x
		  JOIN pam_entry_grants g ON g.principal_type = 'user' AND g.principal_id = x.id::text AND g.org_id = $1::uuid
		       AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  JOIN pam_entries e ON e.id = g.entry_id AND e.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'vault_access', v.id::text, v.name::text
		  FROM ext x
		  JOIN vault_access_grants g ON g.principal_type = 'user' AND g.principal_id = x.id AND g.org_id = $1::uuid
		       AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  JOIN vault_secrets v ON v.id = g.secret_id AND v.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'group', gr.id::text, gr.name::text
		  FROM ext x
		  JOIN group_memberships g ON g.user_id = x.id AND g.org_id = $1::uuid
		       AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  JOIN groups gr ON gr.id = g.group_id AND gr.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'role', r.id::text, r.name::text
		  FROM ext x
		  JOIN user_roles g ON g.user_id = x.id AND g.org_id = $1::uuid
		       AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  JOIN roles r ON r.id = g.role_id AND r.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'network_service', r.resource_id::text,
		       COALESCE(zs.name, r.resource_name, r.resource_id::text)::text
		  FROM ext x
		  JOIN access_requests r ON r.requester_id = x.id AND r.org_id = $1::uuid
		       AND r.resource_type = 'network_service' AND r.status = 'fulfilled'
		       AND (r.expires_at IS NULL OR r.expires_at > NOW())
		  LEFT JOIN ziti_services zs ON zs.id = r.resource_id AND zs.org_id = $1::uuid
		UNION
		SELECT x.id, x.sponsor, 'device', t.target_id,
		       COALESCE(NULLIF(ag.metadata->>'hostname', ''), t.target_id)
		  FROM ext x
		  JOIN users u ON u.id = x.id AND u.org_id = $1::uuid AND u.account_status = 'active'
		  JOIN vendor_engagements e ON e.org_id = u.org_id AND e.vendor_org_id = u.vendor_org_id
		       AND e.status = 'open' AND e.starts_at <= NOW() AND e.ends_at > NOW()
		       AND (cardinality(e.member_user_ids) = 0 OR u.id = ANY (e.member_user_ids))
		  JOIN vendor_engagement_targets t ON t.engagement_id = e.id AND t.org_id = e.org_id AND t.target_type = 'device'
		  LEFT JOIN enrolled_agents ag ON ag.agent_id = t.target_id AND ag.org_id = t.org_id
		 WHERE NOT EXISTS (SELECT 1 FROM vendor_access_exclusions z
		                    WHERE z.engagement_id = e.id AND z.org_id = e.org_id AND z.user_id = u.id
		                      AND z.target_type = 'device' AND z.target_id = t.target_id)),
	published AS (
		SELECT t.id::text AS rid, sp.id AS sponsor,
		       v.name || ': ' || COALESCE(pe.name, a.name, zs.name, t.target_id::text) || ' (' || t.target_type || ')' AS name
		  FROM vendor_org_targets t
		  JOIN vendor_organizations v ON v.id = t.vendor_org_id AND v.org_id = t.org_id
		       AND v.closed_list AND v.status <> 'closed'
		  LEFT JOIN users sp ON sp.id = v.default_sponsor_user_id AND sp.org_id = t.org_id
		       AND sp.enabled AND COALESCE(sp.user_type, '') <> 'external'
		  LEFT JOIN pam_entries pe ON t.target_type = 'pam_entry' AND pe.id = t.target_id AND pe.org_id = t.org_id
		  LEFT JOIN applications a ON t.target_type = 'application' AND a.id = t.target_id AND a.org_id = t.org_id
		  LEFT JOIN ziti_services zs ON t.target_type = 'network_service' AND zs.id = t.target_id AND zs.org_id = t.org_id
		 WHERE t.org_id = $1::uuid)
	INSERT INTO review_items (id, review_id, user_id, resource_type, resource_id, resource_name, decision, org_id, reviewer_id)
	SELECT gen_random_uuid(), $2::uuid, user_id, kind, rid, left(name, 255), 'pending', $1::uuid,
	       CASE WHEN $3::boolean THEN sponsor END
	  FROM grants
	UNION ALL
	SELECT gen_random_uuid(), $2::uuid, NULL, 'vendor_target', rid, left(name, 255), 'pending', $1::uuid,
	       CASE WHEN $3::boolean THEN sponsor END
	  FROM published`

func (s *Service) populateVendorAccessItems(ctx context.Context, tx pgx.Tx, review *AccessReview) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, vendorGrantsSQL, org.ID, review.ID, review.ReviewerID == ""); err != nil {
		return fmt.Errorf("list vendor grants: %w", err)
	}
	return nil
}

// notifyVendorReviewers tells each sponsor how many items of a started review
// wait for them. Best-effort: the review stands whether or not they are told.
func (s *Service) notifyVendorReviewers(ctx context.Context, orgID string, review *AccessReview) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT reviewer_id::text, count(*) FROM review_items
		 WHERE review_id = $1 AND org_id = $2 AND reviewer_id IS NOT NULL
		 GROUP BY reviewer_id`, review.ID, orgID)
	if err != nil {
		s.logger.Warn("vendor access review: listing the reviewers to tell failed", zap.Error(err))
		return
	}
	waiting := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err == nil {
			waiting[id] = n
		}
	}
	rows.Close()
	notif := notifications.NewService(s.db, s.logger)
	for id, n := range waiting {
		if err := notif.CreateMultiChannelNotification(ctx, id, orgID, notifications.TypeApprovalPending,
			"Vendor access waits for your review",
			fmt.Sprintf("Decide whether %d grant(s) held by the people you sponsor should be kept.", n),
			"/reviews/"+review.ID, map[string]interface{}{"review_id": review.ID}); err != nil {
			s.logger.Warn("vendor access review: telling a sponsor failed", zap.String("user_id", logsafe.Clean(id)), zap.Error(err))
		}
	}
}

// revokeVendorGrant ends one identity's grant at every place that enforces it,
// inside tx.
func revokeVendorGrant(ctx context.Context, tx pgx.Tx, orgID, userID, kind, rid string) error {
	exec := func(step, sql string, args ...any) error {
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
		return nil
	}
	exclude := func() error {
		return jitgrant.ExcludeFromEngagements(ctx, tx, orgID, userID, kind, rid)
	}
	// The requests that granted it no longer count as access held.
	endRequests := func(requestType string) error {
		return exec("end requests", `
			UPDATE access_requests SET status = 'expired', updated_at = NOW()
			 WHERE org_id = $1::uuid AND requester_id = $2::uuid AND resource_type = $3
			   AND resource_id::text = $4 AND status = 'fulfilled'`, orgID, userID, requestType, rid)
	}
	removeAttribute := func(attribute string) error {
		return exec("queue the overlay attribute's removal", `
			INSERT INTO network_revocation_queue (org_id, user_id, reason, attribute)
			VALUES ($1::uuid, $2::uuid, 'access_review', $3)`, orgID, userID, attribute)
	}

	var steps []func() error
	revoke := func() error { return jitgrant.Revoke(ctx, tx, kind, userID, rid, orgID) }
	switch kind {
	case "role", "group":
		steps = []func() error{revoke, func() error { return endRequests(kind) }}
	case "application":
		steps = []func() error{revoke, exclude,
			func() error {
				return exec("revoke refresh tokens", `
					DELETE FROM oauth_refresh_tokens
					 WHERE org_id = $1::uuid AND user_id = $2::uuid
					   AND client_id IN (SELECT client_id FROM applications WHERE id = $3::uuid AND org_id = $1::uuid)`,
					orgID, userID, rid)
			},
			func() error { return removeAttribute("app-" + rid) },
			func() error { return endRequests(kind) }}
	case "pam_entry":
		steps = []func() error{revoke, exclude,
			func() error {
				return exec("revoke launch approvals", `
					UPDATE pam_entry_access_requests SET status = 'revoked'
					 WHERE org_id = $1::uuid AND requester_id = $2::uuid AND entry_id = $3::uuid
					   AND status IN ('pending', 'approved')`, orgID, userID, rid)
			},
			func() error { return endRequests(kind) }}
	case "vault_access":
		steps = []func() error{revoke,
			func() error {
				return exec("revoke checkouts", `
					UPDATE vault_checkouts SET status = 'revoked', returned_at = NOW()
					 WHERE org_id = $1::uuid AND principal_id = $2::uuid AND secret_id = $3::uuid AND status = 'active'`,
					orgID, userID, rid)
			},
			func() error {
				return exec("rotate the credential", `
					UPDATE credential_rotation_policies SET next_run_at = NOW()
					 WHERE org_id = $1::uuid AND secret_id = $2::uuid AND rotate_on_checkout = true`, orgID, rid)
			},
			func() error { return endRequests("vault_credential") }}
	case "network_service":
		steps = []func() error{func() error {
			rows, err := tx.Query(ctx, `
				UPDATE access_requests SET status = 'expired', updated_at = NOW()
				 WHERE org_id = $1::uuid AND requester_id = $2::uuid AND resource_type = 'network_service'
				   AND resource_id::text = $3 AND status = 'fulfilled'
				RETURNING id::text`, orgID, userID, rid)
			if err != nil {
				return fmt.Errorf("end network requests: %w", err)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return fmt.Errorf("end network requests: %w", err)
			}
			for _, id := range ids {
				if err := exec("drop the queued overlay grant",
					`DELETE FROM network_grant_queue WHERE org_id = $1::uuid AND request_id = $2::uuid AND state = 'pending'`,
					orgID, id); err != nil {
					return err
				}
				if err := removeAttribute(jitNetworkAttribute(id)); err != nil {
					return err
				}
			}
			return nil
		}}
	case "device":
		// Remote support on a device exists only through an engagement; the
		// relay ends a running session that the engagement no longer covers.
		steps = []func() error{exclude}
	default:
		return fmt.Errorf("unsupported vendor grant type %q", kind)
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	// Rebuild the person's overlay identities at the next user sync, which
	// drops every attribute the removed grant carried.
	return exec("resync overlay identities",
		`UPDATE ziti_identities SET group_attrs_synced_at = NULL WHERE org_id = $1::uuid AND user_id = $2::uuid`,
		orgID, userID)
}

// revokeVendorItem enforces a revoked item of a vendor access review and
// audits it. It returns the users whose sessions the caller cuts after the
// commit. actor is the reviewer, or "system" at a campaign's deadline.
func (s *Service) revokeVendorItem(ctx context.Context, tx pgx.Tx, itemID, orgID, actor string) ([]string, error) {
	var kind, rid string
	var userID *string
	if err := tx.QueryRow(ctx,
		`SELECT resource_type, user_id::text, resource_id FROM review_items WHERE id = $1 AND org_id = $2`,
		itemID, orgID).Scan(&kind, &userID, &rid); err != nil {
		return nil, fmt.Errorf("load review item %s for revocation: %w", itemID, err)
	}

	var users []string
	targetType, targetID := kind, rid
	if kind == "vendor_target" {
		var vendorID string
		err := tx.QueryRow(ctx, `
			DELETE FROM vendor_org_targets WHERE id = $1::uuid AND org_id = $2::uuid
			RETURNING vendor_org_id::text, target_type, target_id::text`, rid, orgID).
			Scan(&vendorID, &targetType, &targetID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil // already closed
		}
		if err != nil {
			return nil, fmt.Errorf("close the vendor's target: %w", err)
		}
		rows, err := tx.Query(ctx,
			`SELECT id::text FROM users WHERE vendor_org_id = $1::uuid AND org_id = $2::uuid AND user_type = 'external'`,
			vendorID, orgID)
		if err != nil {
			return nil, fmt.Errorf("list the vendor's users: %w", err)
		}
		if users, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, fmt.Errorf("list the vendor's users: %w", err)
		}
		// An open engagement would grant the target to whoever joins it next.
		if _, err := tx.Exec(ctx, `
			DELETE FROM vendor_engagement_targets t USING vendor_engagements e
			 WHERE e.id = t.engagement_id AND e.org_id = t.org_id AND e.status = 'open'
			   AND t.org_id = $1::uuid AND e.vendor_org_id = $2::uuid AND t.target_type = $3 AND t.target_id = $4`,
			orgID, vendorID, targetType, targetID); err != nil {
			return nil, fmt.Errorf("take the target off the vendor's engagements: %w", err)
		}
		if err := auditVendorRevocation(ctx, tx, orgID, itemID, actor, vendorID, "vendor_organization", targetType, targetID); err != nil {
			return nil, err
		}
	} else if userID != nil {
		users = []string{*userID}
	}

	for _, u := range users {
		if err := revokeVendorGrant(ctx, tx, orgID, u, targetType, targetID); err != nil {
			return nil, fmt.Errorf("revoke access for review item %s: %w", itemID, err)
		}
		// Sever live overlay circuits, as every review revocation does.
		if _, err := tx.Exec(ctx,
			`INSERT INTO network_revocation_queue (org_id, user_id, reason) VALUES ($1::uuid, $2::uuid, 'access_review')`,
			orgID, u); err != nil {
			return nil, fmt.Errorf("queue circuit severance: %w", err)
		}
		if err := auditVendorRevocation(ctx, tx, orgID, itemID, actor, u, "user", targetType, targetID); err != nil {
			return nil, err
		}
	}
	return users, nil
}

// auditVendorRevocation records, in tx, who or which vendor lost what.
func auditVendorRevocation(ctx context.Context, tx pgx.Tx, orgID, itemID, actor, subjectID, subjectType, resourceType, resourceID string) error {
	details, _ := json.Marshal(map[string]any{
		"review_item_id": itemID, "resource_type": resourceType, "resource_id": resourceID,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (id, event_type, category, action, outcome, actor_id, actor_ip, target_id, target_type, details, created_at, org_id)
		VALUES (gen_random_uuid(), 'access', 'governance', 'access_review.revoked', 'success', $1, '0.0.0.0', $2, $3, $4, NOW(), $5)
	`, actor, subjectID, subjectType, string(details), orgID); err != nil {
		return fmt.Errorf("audit access-review revocation for item %s: %w", itemID, err)
	}
	return nil
}

// revokeItem enforces a revoked item by its review's type.
func (s *Service) revokeItem(ctx context.Context, tx pgx.Tx, reviewID, itemID, orgID, decidedBy string) ([]string, error) {
	var vendorReview bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_reviews WHERE id = $1 AND org_id = $2 AND type = $3)`,
		reviewID, orgID, string(ReviewTypeVendorAccess)).Scan(&vendorReview); err != nil {
		return nil, fmt.Errorf("load review %s for revocation: %w", reviewID, err)
	}
	if vendorReview {
		return s.revokeVendorItem(ctx, tx, itemID, orgID, decidedBy)
	}
	userID, err := s.revokeReviewItemAccess(ctx, tx, itemID, orgID, decidedBy)
	if err != nil || userID == "" {
		return nil, err
	}
	return []string{userID}, nil
}

// refuseExternalReviewer refuses an external user a decision in a vendor
// access review: nobody certifies their own side's access.
func (s *Service) refuseExternalReviewer(ctx context.Context, orgID, reviewType, callerID string) (bool, error) {
	if ReviewType(reviewType) != ReviewTypeVendorAccess {
		return false, nil
	}
	return externalid.IsExternal(ctx, s.db.Pool, orgID, callerID)
}

// decidesEveryItem reports whether userID is the reviewer of each of itemIDs.
func (s *Service) decidesEveryItem(ctx context.Context, orgID, reviewID, userID string, itemIDs []string) (bool, error) {
	wanted := map[string]bool{}
	for _, id := range itemIDs {
		wanted[id] = true
	}
	if len(wanted) == 0 {
		return false, nil
	}
	var n int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM review_items i
		 WHERE i.review_id = $1 AND i.org_id = $2 AND i.id::text = ANY($4) AND `+itemReviewedBy("i", "$3"),
		reviewID, orgID, userID, itemIDs).Scan(&n); err != nil {
		return false, err
	}
	return n == len(wanted), nil
}

// reviewsAnItem reports whether userID is the reviewer of any item of the
// review, which lets them read the review and their own items.
func (s *Service) reviewsAnItem(ctx context.Context, reviewID, userID string) bool {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false
	}
	var ok bool
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM review_items i WHERE i.review_id = $1 AND i.org_id = $2 AND `+itemReviewedBy("i", "$3")+`)`,
		reviewID, org.ID, userID).Scan(&ok); err != nil {
		s.logger.Warn("could not check an item reviewer", zap.Error(err))
		return false
	}
	return ok
}

// checkVendorReviewDeadlines ends the vendor access campaign runs past their
// deadline and grace period, each under its own organization. With auto_revoke, what nobody
// decided is revoked, and a run is closed only once every such revocation has
// committed, so a failed one is tried again on the next tick.
func (s *Service) checkVendorReviewDeadlines(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background deadline sweep; each run is handled under the organization of its own row
		`SELECT cr.id::text, cr.org_id::text, cr.review_id::text, c.auto_revoke
		   FROM campaign_runs cr
		   JOIN certification_campaigns c ON c.id = cr.campaign_id AND c.org_id = cr.org_id
		   JOIN access_reviews ar ON ar.id = cr.review_id AND ar.org_id = cr.org_id
		  WHERE cr.status = 'in_progress' AND `+campaignRunEndsSQL+` < NOW() AND ar.type = 'vendor_access'`)
	if err != nil {
		s.logger.Error("Failed to query expired vendor review runs", zap.Error(err))
		return
	}
	type run struct {
		id, orgID, reviewID string
		autoRevoke          bool
	}
	var runs []run
	for rows.Next() {
		var r run
		if err := rows.Scan(&r.id, &r.orgID, &r.reviewID, &r.autoRevoke); err != nil {
			s.logger.Error("Failed to scan expired vendor review run", zap.Error(err))
			continue
		}
		runs = append(runs, r)
	}
	rows.Close()
	for _, r := range runs {
		if err := s.expireVendorRun(orgctx.With(ctx, orgctx.Org{ID: r.orgID}), r.orgID, r.id, r.reviewID, r.autoRevoke); err != nil {
			s.logger.Error("Failed to expire a vendor review run; the next sweep tries again",
				zap.String("run_id", r.id), zap.Error(err))
		}
	}
}

func (s *Service) expireVendorRun(ctx context.Context, orgID, runID, reviewID string, autoRevoke bool) error {
	revoked := 0
	// A review an administrator canceled asks nothing of anyone.
	var canceled bool
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM access_reviews WHERE id = $1::uuid AND org_id = $2 AND status = 'canceled')`,
		reviewID, orgID).Scan(&canceled); err != nil {
		return err
	}
	if autoRevoke && !canceled {
		rows, err := s.db.Pool.Query(ctx,
			`SELECT id::text FROM review_items WHERE review_id = $1 AND org_id = $2 AND decision = 'pending'`,
			reviewID, orgID)
		if err != nil {
			return err
		}
		pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, itemID := range pending {
			if err := s.autoRevokeVendorItem(ctx, orgID, itemID); err != nil {
				return err
			}
		}
		if err := s.db.Pool.QueryRow(ctx,
			`SELECT count(*) FROM review_items WHERE review_id = $1 AND org_id = $2 AND decision = 'revoked' AND decided_by IS NULL`,
			reviewID, orgID).Scan(&revoked); err != nil {
			return err
		}
	}
	if err := s.endReview(ctx, orgID, runID, &reviewID); err != nil {
		return err
	}
	_, err := s.db.Pool.Exec(ctx, `
		UPDATE campaign_runs
		   SET status = 'expired', completed_at = NOW(), auto_revoked_items = $3,
		       reviewed_items = (SELECT count(*) FROM review_items WHERE review_id = $4::uuid AND org_id = $2 AND decision <> 'pending')
		 WHERE id = $1 AND org_id = $2`, runID, orgID, revoked, reviewID)
	return err
}

func (s *Service) autoRevokeVendorItem(ctx context.Context, orgID, itemID string) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE review_items
		   SET decision = 'revoked', comments = 'Auto-revoked: campaign deadline expired', decided_at = NOW()
		 WHERE id = $1 AND org_id = $2 AND decision = 'pending'`, itemID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil // decided since it was listed
	}
	users, err := s.revokeVendorItem(ctx, tx, itemID, orgID, "system")
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, u := range users {
		s.killUserSessions(ctx, u, "access_review_deadline")
	}
	return nil
}
