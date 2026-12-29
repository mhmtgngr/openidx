package governance

// What an attestation campaign's due date, reminder days and escalation days
// do. The campaigns are managed by admin-api (internal/admin/attestation.go);
// this service's hourly sweep, which one replica runs, acts on their time.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/ssfsignal"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/notifications"
)

// checkAttestationCampaigns closes the campaigns that are due, then reminds the
// reviewers and escalates to the administrators for those still open.
func (s *Service) checkAttestationCampaigns(ctx context.Context) {
	s.closeDueAttestations(ctx)
	s.remindAttestationReviewers(ctx)
	s.escalateAttestationItems(ctx)
}

// closeDueAttestations ends each active campaign past its due date, under its
// own organization. A campaign that was overdue before due dates were acted on
// (migration 291) is closed with nothing revoked.
func (s *Service) closeDueAttestations(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background due-date sweep; each campaign is handled under the organization of its own row
		`SELECT id::text, org_id::text, COALESCE(auto_revoke_on_expiry, false), COALESCE(due_date < unenforced_before, false)
		   FROM attestation_campaigns
		  WHERE status = 'active' AND due_date <= NOW()`)
	if err != nil {
		s.logger.Error("Failed to query due attestation campaigns", zap.Error(err))
		return
	}
	type due struct {
		ID, OrgID          string
		AutoRevoke, Lapsed bool
	}
	campaigns, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		s.logger.Error("Failed to read due attestation campaigns", zap.Error(err))
		return
	}
	for _, c := range campaigns {
		orgCtx := orgctx.With(ctx, orgctx.Org{ID: c.OrgID})
		if err := s.closeAttestation(orgCtx, c.OrgID, c.ID, c.AutoRevoke && !c.Lapsed, c.Lapsed); err != nil {
			s.logger.Error("Failed to close a due attestation campaign; the next sweep tries again",
				zap.String("campaign_id", c.ID), zap.Error(err))
		}
	}
}

// closeAttestation revokes the undecided items when autoRevoke is set, then
// closes the campaign. It stays active until every revocation has committed, so
// a failed one is tried again.
func (s *Service) closeAttestation(ctx context.Context, orgID, campaignID string, autoRevoke, lapsed bool) error {
	if autoRevoke {
		rows, err := s.db.Pool.Query(ctx,
			`SELECT id::text FROM attestation_items WHERE campaign_id = $1 AND org_id = $2 AND decision = 'pending'`,
			campaignID, orgID)
		if err != nil {
			return err
		}
		pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		var failed []error
		for _, itemID := range pending {
			if err := s.autoRevokeAttestationItem(ctx, orgID, itemID); err != nil {
				failed = append(failed, err)
			}
		}
		if len(failed) > 0 {
			return errors.Join(failed...)
		}
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The campaign row first: a reviewer's decision holds it while it commits.
	var name string
	err = tx.QueryRow(ctx,
		`UPDATE attestation_campaigns SET status = 'expired', completed_at = NOW()
		  WHERE id = $1 AND org_id = $2 AND status = 'active' RETURNING name`, campaignID, orgID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE attestation_items SET comments = $3 WHERE campaign_id = $1 AND org_id = $2 AND decision = 'pending'`,
		campaignID, orgID, notDecidedNote)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	data := map[string]interface{}{"campaign_id": campaignID}
	switch {
	case lapsed:
		s.tellAdministrators(ctx, orgID, "An overdue attestation was closed",
			fmt.Sprintf("The due date of %s passed before this upgrade. Nothing was revoked and the undecided items are recorded as not decided.", name),
			"/attestation-campaigns", data)
	case tag.RowsAffected() > 0:
		s.tellAdministrators(ctx, orgID, "An attestation closed at its due date",
			fmt.Sprintf("%d item(s) of the campaign %s were not decided. It takes no more decisions and that access stays as it is.", tag.RowsAffected(), name),
			"/attestation-campaigns", data)
	}
	return nil
}

// autoRevokeAttestationItem revokes one undecided item the way a reviewer's
// revocation does. It never takes away the organization's last administrator:
// that item stays undecided.
func (s *Service) autoRevokeAttestationItem(ctx context.Context, orgID, itemID string) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var resourceType string
	var userID, resourceID *string
	err = tx.QueryRow(ctx, `
		UPDATE attestation_items
		   SET decision = 'revoked', comments = 'Auto-revoked: campaign deadline expired', decided_at = NOW()
		 WHERE id = $1 AND org_id = $2 AND decision = 'pending'
		 RETURNING resource_type, user_id::text, resource_id::text`, itemID, orgID).Scan(&resourceType, &userID, &resourceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // decided since it was listed
	}
	if err != nil {
		return err
	}
	err = jitgrant.RevokeKeepingAdministrator(ctx, tx, resourceType, userID, resourceID, orgID)
	if errors.Is(err, jitgrant.ErrLastAdministrator) {
		s.logger.Warn("attestation due date: the last administrator keeps the role; its item stays undecided",
			zap.String("item_id", logsafe.Clean(itemID)))
		return nil
	}
	if err != nil {
		return fmt.Errorf("revoke the access of attestation item %s: %w", itemID, err)
	}
	subject, subjectType := userID, "user"
	if subject == nil {
		subject, subjectType = resourceID, resourceType
	}
	details, _ := json.Marshal(map[string]any{
		"attestation_item_id": itemID, "resource_type": resourceType, "resource_id": resourceID,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (id, event_type, category, action, outcome, actor_id, actor_ip, target_id, target_type, details, created_at, org_id)
		VALUES (gen_random_uuid(), 'access', 'governance', 'attestation.revoked', 'success', 'system', '0.0.0.0', $1, $2, $3, NOW(), $4)
	`, subject, subjectType, string(details), orgID); err != nil {
		return fmt.Errorf("audit the revocation of attestation item %s: %w", itemID, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if userID != nil && jitgrant.TokenCarries(resourceType) {
		s.killUserSessions(ctx, *userID, "attestation_deadline")
		if err := ssfsignal.EnqueueClaimsChange(ctx, s.db.Pool, orgID, "attestation.revoked", *userID); err != nil {
			s.logger.Error("a role or group changed, but the token-claims-change signal was not enqueued",
				logsafe.String("user_id", *userID), zap.Error(err))
		}
	}
	return nil
}

// remindAttestationReviewers tells each reviewer who still has items that their
// campaign is due, once as each of its reminder days is reached. A day already
// past when the item was created is covered by the notice it got then.
func (s *Service) remindAttestationReviewers(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background reminder sweep; each reviewer is told under the organization of the item's row
		`UPDATE attestation_items i SET reminded_at = NOW()
		   FROM attestation_campaigns c
		  WHERE c.id = i.campaign_id AND c.org_id = i.org_id AND c.status = 'active' AND c.due_date > NOW()
		    AND i.decision = 'pending' AND i.reviewer_id IS NOT NULL
		    AND EXISTS (
		        SELECT 1 FROM (SELECT c.due_date - make_interval(days => CASE WHEN d.v ~ '^[0-9]{1,4}$' THEN d.v::int END) AS at
		                 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(c.reminder_days) = 'array'
		                      THEN c.reminder_days ELSE '[]'::jsonb END) d(v)) t
		         WHERE t.at <= NOW() AND t.at > i.created_at AND (i.reminded_at IS NULL OR i.reminded_at < t.at))
		 RETURNING i.org_id::text, c.id::text, c.name, to_char(c.due_date AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI "UTC"'), i.reviewer_id::text`)
	if err != nil {
		s.logger.Error("Failed to select the attestation reminders", zap.Error(err))
		return
	}
	type reminder struct{ OrgID, CampaignID, Campaign, Due, Reviewer string }
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[reminder])
	if err != nil {
		s.logger.Error("Failed to read the attestation reminders", zap.Error(err))
		return
	}
	waiting := map[reminder]int{}
	for _, r := range items {
		waiting[r]++
	}
	notif := notifications.NewService(s.db, s.logger)
	for r, n := range waiting {
		if err := notif.CreateMultiChannelNotification(orgctx.With(ctx, orgctx.Org{ID: r.OrgID}), r.Reviewer, r.OrgID,
			notifications.TypeApprovalPending, "An attestation is due",
			fmt.Sprintf("%d item(s) of the campaign %s wait for your decision. It closes on %s.", n, r.Campaign, r.Due),
			"/attestation-campaigns", map[string]interface{}{"campaign_id": r.CampaignID}); err != nil {
			s.logger.Warn("attestation reminder: telling a reviewer failed",
				zap.String("user_id", logsafe.Clean(r.Reviewer)), zap.Error(err))
		}
	}
}

// escalateAttestationItems tells the administrators of the items still
// undecided after their campaign's escalation days, once per item.
func (s *Service) escalateAttestationItems(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background escalation sweep; administrators are told under the organization of the item's row
		`UPDATE attestation_items i SET escalated_at = NOW()
		   FROM attestation_campaigns c
		  WHERE c.id = i.campaign_id AND c.org_id = i.org_id AND c.status = 'active'
		    AND (c.due_date IS NULL OR c.due_date > NOW())
		    AND i.decision = 'pending' AND i.escalated_at IS NULL
		    AND c.escalation_after_days > 0
		    AND i.created_at <= NOW() - make_interval(days => LEAST(c.escalation_after_days, 36500))
		 RETURNING i.org_id::text, c.id::text, c.name, c.escalation_after_days::int`)
	if err != nil {
		s.logger.Error("Failed to select the attestation escalations", zap.Error(err))
		return
	}
	type escalation struct {
		OrgID, CampaignID, Campaign string
		Days                        int
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[escalation])
	if err != nil {
		s.logger.Error("Failed to read the attestation escalations", zap.Error(err))
		return
	}
	overdue := map[escalation]int{}
	for _, e := range items {
		overdue[e]++
	}
	for e, n := range overdue {
		s.tellAdministrators(orgctx.With(ctx, orgctx.Org{ID: e.OrgID}), e.OrgID, "Attestation items are overdue for a decision",
			fmt.Sprintf("%d item(s) of the campaign %s are still undecided after %d day(s).", n, e.Campaign, e.Days),
			"/attestation-campaigns", map[string]interface{}{"campaign_id": e.CampaignID})
	}
}
