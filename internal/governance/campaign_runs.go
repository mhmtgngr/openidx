package governance

// The reviewers and the deadline of a certification campaign run. The vendor
// access review keeps its own of both (vendor_review.go).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/notifications"
)

// The reviewer strategies of a campaign beside sponsor, which is the vendor
// access review's.
const (
	reviewerStrategySpecificUser = "specific_user"
	reviewerStrategyRole         = "role"
	reviewerStrategyManager      = "manager"
	reviewerStrategyAppOwner     = "app_owner"
)

// reviewerStrategy gives a strategy its one name. The console used to send, and
// rows still hold, role_based for role.
func reviewerStrategy(name string) string {
	if name == "role_based" {
		return reviewerStrategyRole
	}
	return name
}

// defaultCampaignDays is how long a review stays open when its campaign states
// no duration. Without one a run would be past its deadline as it starts.
const defaultCampaignDays = 30

func campaignDays(stated int) int {
	if stated <= 0 {
		return defaultCampaignDays
	}
	return stated
}

// campaignRunEndsSQL is when run cr of campaign c is ended: at its deadline,
// and with auto-revoke only after the campaign's grace period, in which its
// reviewers may still decide.
const campaignRunEndsSQL = `(cr.deadline + CASE WHEN c.auto_revoke
	THEN make_interval(days => GREATEST(COALESCE(c.grace_period_days, 0), 0)) ELSE interval '0' END)`

// administratorsSQL lists the organization's ($1) administrators who can sign
// in.
const administratorsSQL = jitgrant.AdministratorsSQL

// campaignReviewer is who the whole review of a run is assigned to: the named
// user or a holder of the named role, and an administrator when there is none
// or when each item goes to its own reviewer.
func (s *Service) campaignReviewer(ctx context.Context, orgID string, c *ScheduledCampaign) (string, error) {
	var sql, arg string
	switch reviewerStrategy(c.ReviewerStrategy) {
	case reviewerStrategySpecificUser:
		if c.ReviewerID != nil {
			sql, arg = `SELECT u.id::text FROM users u
				 WHERE u.org_id = $1 AND u.id::text = $2 AND u.enabled AND COALESCE(u.user_type, '') <> 'external'`, *c.ReviewerID
		}
	case reviewerStrategyRole:
		if c.ReviewerRole != nil {
			sql, arg = `SELECT u.id::text FROM users u
				  JOIN user_roles ur ON ur.user_id = u.id AND ur.org_id = u.org_id
				       AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
				  JOIN roles r ON r.id = ur.role_id AND r.org_id = u.org_id
				 WHERE u.org_id = $1 AND r.name = $2 AND u.enabled AND COALESCE(u.user_type, '') <> 'external'
				 ORDER BY u.created_at, u.id LIMIT 1`, *c.ReviewerRole
		}
	}
	var reviewer string
	if sql != "" {
		err := s.db.Pool.QueryRow(ctx, sql, orgID, arg).Scan(&reviewer)
		if err == nil {
			return reviewer, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", fmt.Errorf("resolve the campaign reviewer: %w", err)
		}
	}
	if err := s.db.Pool.QueryRow(ctx, administratorsSQL+` LIMIT 1`, orgID).Scan(&reviewer); err != nil {
		return "", fmt.Errorf("find an administrator to review the campaign: %w", err)
	}
	return reviewer, nil
}

// assignItemReviewers gives each item of a manager or app_owner campaign its
// own reviewer: the subject's manager, or the owner the entitlement catalog
// records for the role, group or application. Nobody is given their own access;
// an item with nobody else stays with the review's administrator.
func (s *Service) assignItemReviewers(ctx context.Context, orgID, reviewID, strategy string) error {
	var assign string
	switch strategy {
	case reviewerStrategyManager:
		assign = `
		UPDATE review_items i
		   SET reviewer_id = (
			SELECT m.id FROM users u
			  JOIN users m ON m.id = u.manager_id AND m.org_id = u.org_id
			 WHERE u.id = i.user_id AND u.org_id = i.org_id
			   AND m.enabled AND COALESCE(m.user_type, '') <> 'external' AND m.id <> i.user_id)
		 WHERE i.review_id = $1 AND i.org_id = $2`
	case reviewerStrategyAppOwner:
		assign = `
		UPDATE review_items i
		   SET reviewer_id = (
			SELECT m.id FROM entitlement_metadata em
			  JOIN users m ON m.id = em.owner_id AND m.org_id = em.org_id
			 WHERE em.org_id = i.org_id AND em.entitlement_id::text = i.resource_id::text
			   AND em.entitlement_type = CASE i.resource_type
			       WHEN 'group' THEN 'group' WHEN 'application' THEN 'application' ELSE 'role' END
			   AND m.enabled AND COALESCE(m.user_type, '') <> 'external' AND m.id <> i.user_id)
		 WHERE i.review_id = $1 AND i.org_id = $2`
	default:
		return nil
	}
	_, err := s.db.Pool.Exec(ctx, assign, reviewID, orgID)
	return err
}

// reassignOwnItems gives every undecided item whose subject is the one to
// decide it to another administrator, since nobody keeps their own access by
// deciding on it. It leaves an item alone when there is nobody else, and
// answers how many items each administrator was given.
func reassignOwnItems(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, orgID, reviewID string) (map[string]int, error) {
	rows, err := q.Query(ctx, `
		UPDATE review_items i
		   SET reviewer_id = (SELECT a.id::uuid FROM (`+administratorsSQL+`) a(id)
		                       WHERE a.id <> i.user_id::text LIMIT 1)
		  FROM access_reviews r
		 WHERE r.id = i.review_id AND r.org_id = i.org_id
		   AND i.org_id = $1 AND i.review_id = $2 AND i.decision = 'pending'
		   AND i.user_id = COALESCE(i.reviewer_id, r.reviewer_id)
		   AND EXISTS (SELECT 1 FROM (`+administratorsSQL+`) b(id) WHERE b.id <> i.user_id::text)
		RETURNING i.reviewer_id::text`, orgID, reviewID)
	if err != nil {
		return nil, err
	}
	given := map[string]int{}
	var id string
	_, err = pgx.ForEachRow(rows, []any{&id}, func() error {
		given[id]++
		return nil
	})
	return given, err
}

// tellReassigned tells the administrators who were given a reviewer's own
// items in a review made outside a campaign. Best-effort.
func (s *Service) tellReassigned(ctx context.Context, orgID string, review *AccessReview, given map[string]int) {
	notif := notifications.NewService(s.db, s.logger)
	for id, n := range given {
		if err := notif.CreateMultiChannelNotification(ctx, id, orgID, notifications.TypeApprovalPending,
			"An access review waits for you",
			fmt.Sprintf("Decide %d item(s) of the review %s. They are about their reviewer's own access, so they go to you as an administrator.", n, review.Name),
			"/reviews/"+review.ID, map[string]interface{}{"review_id": review.ID}); err != nil {
			s.logger.Warn("access review: telling an administrator failed", zap.String("user_id", logsafe.Clean(id)), zap.Error(err))
		}
	}
}

// notifyCampaignReviewers tells each person a run's review gives something to
// decide how many items wait for them: an item's own reviewer, and the review's
// reviewerID for the items without one. A vendor access review that names
// no reviewer tells its sponsors itself. With replaced, reviewerID stands in for
// the campaign's named reviewer and is told so.
// Best-effort: the review stands whether or not they are told.
func (s *Service) notifyCampaignReviewers(ctx context.Context, orgID, reviewID, reviewName, reviewerID string, replaced bool) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT COALESCE(reviewer_id::text, $3), count(*) FROM review_items
		 WHERE review_id = $1 AND org_id = $2
		 GROUP BY 1`, reviewID, orgID, reviewerID)
	if err != nil {
		s.logger.Warn("campaign run: listing the reviewers to tell failed", zap.Error(err))
		return
	}
	waiting := map[string]int{}
	var id string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&id, &n}, func() error {
		waiting[id] = n
		return nil
	}); err != nil {
		s.logger.Warn("campaign run: listing the reviewers to tell failed", zap.Error(err))
		return
	}
	notif := notifications.NewService(s.db, s.logger)
	for id, n := range waiting {
		body := fmt.Sprintf("Decide %d item(s) of the review %s.", n, reviewName)
		if replaced && id == reviewerID {
			body += " The campaign's named reviewer can no longer review, so it goes to you as an administrator."
		}
		if err := notif.CreateMultiChannelNotification(ctx, id, orgID, notifications.TypeApprovalPending,
			"An access review waits for you",
			body,
			"/reviews/"+reviewID, map[string]interface{}{"review_id": reviewID}); err != nil {
			s.logger.Warn("campaign run: telling a reviewer failed", zap.String("user_id", logsafe.Clean(id)), zap.Error(err))
		}
	}
}

// checkCampaignDeadlines ends the campaign runs past their deadline and grace
// period, each under its own organization. With auto_revoke, what nobody decided is revoked, and a
// run is closed only once every such revocation has committed, so a failed one
// is tried again on the next tick.
//
// A run whose deadline passed before the upgrade that started processing
// deadlines (migration 288) is closed with nothing revoked.
func (s *Service) checkCampaignDeadlines(ctx context.Context) {
	s.closeReviewsOfEndedRuns(ctx)
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background deadline sweep; each run is handled under the organization of its own row
		`SELECT cr.id::text, cr.org_id::text, cr.review_id::text, c.auto_revoke,
		        COALESCE(cr.deadline < cr.unenforced_before, false)
		   FROM campaign_runs cr
		   JOIN certification_campaigns c ON c.id = cr.campaign_id AND c.org_id = cr.org_id
		  WHERE cr.status = 'in_progress' AND cr.deadline < NOW()
		    AND (`+campaignRunEndsSQL+` < NOW() OR cr.deadline < cr.unenforced_before)
		    AND NOT EXISTS (SELECT 1 FROM access_reviews ar
		                     WHERE ar.id = cr.review_id AND ar.org_id = cr.org_id AND ar.type = 'vendor_access')`)
	if err != nil {
		s.logger.Error("Failed to query expired campaign runs", zap.Error(err))
		return
	}
	type run struct {
		id, orgID          string
		reviewID           *string
		autoRevoke, lapsed bool
	}
	var runs []run
	for rows.Next() {
		var r run
		if err := rows.Scan(&r.id, &r.orgID, &r.reviewID, &r.autoRevoke, &r.lapsed); err != nil {
			s.logger.Error("Failed to scan expired campaign run", zap.Error(err))
			continue
		}
		runs = append(runs, r)
	}
	rows.Close()
	for _, r := range runs {
		runCtx := orgctx.With(ctx, orgctx.Org{ID: r.orgID})
		var err error
		if r.lapsed {
			err = s.closeLapsedRun(runCtx, r.orgID, r.id, r.reviewID)
		} else {
			err = s.expireCampaignRun(runCtx, r.orgID, r.id, r.reviewID, r.autoRevoke)
		}
		if err != nil {
			s.logger.Error("Failed to expire a campaign run; the next sweep tries again",
				zap.String("run_id", r.id), zap.Error(err))
		}
	}
}

// notDecidedNote is written on each item nobody decided before its review
// closed at the deadline.
const notDecidedNote = "Not decided: the campaign deadline passed"

// closeReviewAtDeadline closes, in tx, a review still open when its run ends.
// The review takes no further decision, and what nobody decided stays pending
// with a note saying so. It answers how many items that is.
func closeReviewAtDeadline(ctx context.Context, tx pgx.Tx, orgID string, reviewID *string) (int64, error) {
	tag, err := tx.Exec(ctx,
		`UPDATE access_reviews SET status = 'expired', completed_at = NOW() WHERE id = $1 AND org_id = $2 AND status IN ('pending', 'in_progress')`,
		reviewID, orgID)
	if err != nil || tag.RowsAffected() == 0 {
		return 0, err
	}
	tag, err = tx.Exec(ctx,
		`UPDATE review_items SET comments = $3 WHERE review_id = $1 AND org_id = $2 AND decision = 'pending'`,
		reviewID, orgID, notDecidedNote)
	return tag.RowsAffected(), err
}

// tellAdministrators sends each of the organization's administrators one
// notice. Best-effort: what it reports has already happened.
func (s *Service) tellAdministrators(ctx context.Context, orgID, title, body, link string, data map[string]interface{}) {
	rows, err := s.db.Pool.Query(ctx, administratorsSQL, orgID)
	if err != nil {
		s.logger.Warn("campaign deadline: listing the administrators to tell failed", zap.Error(err))
		return
	}
	admins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		s.logger.Warn("campaign deadline: listing the administrators to tell failed", zap.Error(err))
		return
	}
	notif := notifications.NewService(s.db, s.logger)
	told := map[string]bool{}
	for _, id := range admins {
		if told[id] {
			continue
		}
		told[id] = true
		if err := notif.CreateMultiChannelNotification(ctx, id, orgID, notifications.TypeSecurity, title, body, link, data); err != nil {
			s.logger.Warn("campaign deadline: telling an administrator failed", zap.String("user_id", logsafe.Clean(id)), zap.Error(err))
		}
	}
}

// tellUndecided tells the administrators that a review closed at its deadline
// with items nobody decided. It says nothing when every item was decided.
func (s *Service) tellUndecided(ctx context.Context, orgID, runID string, reviewID *string, undecided int64) {
	if undecided == 0 || reviewID == nil {
		return
	}
	s.tellAdministrators(ctx, orgID, "A certification closed at its deadline",
		fmt.Sprintf("%d item(s) were not decided in time. The review takes no more decisions and that access stays as it is. Run the campaign again to review it.", undecided),
		"/reviews/"+*reviewID, map[string]interface{}{"run_id": runID})
}

// endReview closes a run's review in its own transaction and tells the
// administrators what was left undecided.
func (s *Service) endReview(ctx context.Context, orgID, runID string, reviewID *string) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	undecided, err := closeReviewAtDeadline(ctx, tx, orgID, reviewID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.tellUndecided(ctx, orgID, runID, reviewID, undecided)
	return nil
}

// closeReviewsOfEndedRuns closes the reviews still open although their run
// expired: before runs and reviews closed together, a deadline ended the run
// alone.
func (s *Service) closeReviewsOfEndedRuns(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx,
		//orgscope:ignore cross-org background deadline sweep; each review is closed under the organization of its own row
		`SELECT cr.org_id::text, cr.id::text, ar.id::text
		   FROM campaign_runs cr
		   JOIN access_reviews ar ON ar.id = cr.review_id AND ar.org_id = cr.org_id
		  WHERE cr.status = 'expired' AND ar.status IN ('pending', 'in_progress')`)
	if err != nil {
		s.logger.Error("Failed to query the open reviews of ended campaign runs", zap.Error(err))
		return
	}
	type review struct{ OrgID, RunID, ID string }
	open, err := pgx.CollectRows(rows, pgx.RowToStructByPos[review])
	if err != nil {
		s.logger.Error("Failed to read the open reviews of ended campaign runs", zap.Error(err))
		return
	}
	for _, r := range open {
		if err := s.endReview(orgctx.With(ctx, orgctx.Org{ID: r.OrgID}), r.OrgID, r.RunID, &r.ID); err != nil {
			s.logger.Error("Failed to close the review of an ended campaign run; the next sweep tries again",
				zap.String("run_id", r.RunID), zap.Error(err))
		}
	}
}

func (s *Service) expireCampaignRun(ctx context.Context, orgID, runID string, reviewID *string, autoRevoke bool) error {
	// A review an administrator completed or canceled asks nothing of anyone.
	var open bool
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM access_reviews WHERE id = $1 AND org_id = $2 AND status = 'in_progress')`,
		reviewID, orgID).Scan(&open); err != nil {
		return err
	}
	if autoRevoke && open {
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
		var failed []error
		for _, itemID := range pending {
			if err := s.autoRevokeItem(ctx, orgID, *reviewID, itemID); err != nil {
				failed = append(failed, err)
			}
		}
		if len(failed) > 0 {
			return errors.Join(failed...)
		}
	}
	if err := s.endReview(ctx, orgID, runID, reviewID); err != nil {
		return err
	}
	_, err := s.db.Pool.Exec(ctx, `
		UPDATE campaign_runs
		   SET status = 'expired', completed_at = NOW(),
		       auto_revoked_items = (SELECT count(*) FROM review_items WHERE review_id = $3 AND org_id = $2 AND decision = 'revoked' AND decided_by IS NULL),
		       reviewed_items = (SELECT count(*) FROM review_items WHERE review_id = $3 AND org_id = $2 AND decision <> 'pending')
		 WHERE id = $1 AND org_id = $2`, runID, orgID, reviewID)
	return err
}

// autoRevokeItem revokes one undecided item the way a reviewer's revoke does.
// It never takes away the organization's last administrator: that item stays
// undecided.
func (s *Service) autoRevokeItem(ctx context.Context, orgID, reviewID, itemID string) error {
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
	users, err := s.revokeItem(ctx, tx, reviewID, itemID, orgID, "system")
	if errors.Is(err, errLastAdministrator) {
		s.logger.Warn("campaign deadline: the last administrator keeps the role; its item stays undecided",
			zap.String("item_id", logsafe.Clean(itemID)))
		return nil
	}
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

// closeLapsedRun closes a run that was overdue before deadlines were processed:
// the pending items stay undecided, access stays, and the administrators are
// told.
func (s *Service) closeLapsedRun(ctx context.Context, orgID, runID string, reviewID *string) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
		UPDATE campaign_runs
		   SET status = 'expired', completed_at = $3,
		       reviewed_items = (SELECT count(*) FROM review_items WHERE review_id = $4 AND org_id = $2 AND decision <> 'pending')
		 WHERE id = $1 AND org_id = $2 AND status = 'in_progress'`, runID, orgID, time.Now(), reviewID)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err := closeReviewAtDeadline(ctx, tx, orgID, reviewID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	link := "/access-reviews"
	if reviewID != nil {
		link = "/reviews/" + *reviewID
	}
	s.tellAdministrators(ctx, orgID, "An overdue certification was closed",
		"Its deadline passed before this upgrade. Nothing was revoked and the undecided items are recorded as not decided. Run the campaign again to review them.",
		link, map[string]interface{}{"run_id": runID})
	return nil
}
