package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// whileLocked runs handler against a campaign another transaction has changed
// but not committed, commits that change once handler waits for it, and returns
// the answer.
func whileLocked(t *testing.T, s *Service, campaignID, change string, handler func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	ctx := orgctx.WithBypassRLS(context.Background())
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, change, campaignID); err != nil {
		t.Fatalf("change the campaign: %v", err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- handler() }()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting bool
		if err := s.db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
			t.Fatalf("read the waits: %v", err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the handler never waited for the campaign")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return <-done
}

// The settings a launch checked are the ones it launches with: a past due date
// saved meanwhile would close the campaign at once, revoking with auto-revoke.
func TestALaunchSeesADueDateSavedMeanwhile(t *testing.T) {
	s, campaignID, cleanup := launchFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	w := whileLocked(t, s, campaignID,
		`UPDATE attestation_campaigns SET auto_revoke_on_expiry = true, due_date = NOW() - interval '1 day' WHERE id = $1`,
		func() *httptest.ResponseRecorder { return launch(t, s, campaignID) })
	if w.Code != http.StatusBadRequest {
		t.Errorf("launch: %d %s, want 400", w.Code, w.Body)
	}
	if got := campaignStatus(t, s, campaignID); got != "draft" {
		t.Errorf("the campaign is %q, want draft", got)
	}
}

// A campaign launched while an update waits keeps the settings it launched with.
func TestAnUpdateDoesNotReachACampaignLaunchedMeanwhile(t *testing.T) {
	s, campaignID, cleanup := launchFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	update := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(
			`{"auto_revoke_on_expiry":true,"due_date":"2020-01-01T00:00:00Z"}`)).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: launchOrg}))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: "id", Value: campaignID}}
		c.Set("roles", []string{"admin"})
		s.handleUpdateAttestationCampaign(c)
		return w
	}
	w := whileLocked(t, s, campaignID, `UPDATE attestation_campaigns SET status = 'active' WHERE id = $1`, update)
	if w.Code != http.StatusBadRequest {
		t.Errorf("update: %d %s, want 400", w.Code, w.Body)
	}
	var untouched bool
	if err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(context.Background()),
		`SELECT due_date IS NULL AND NOT auto_revoke_on_expiry FROM attestation_campaigns WHERE id = $1`,
		campaignID).Scan(&untouched); err != nil || !untouched {
		t.Errorf("the launched campaign's settings changed (%v)", err)
	}
}

// A reviewer who cannot be looked up fails the launch; it does not leave the
// item with nobody or give it to somebody else.
func TestALaunchFailsWhenAReviewerCannotBeLookedUp(t *testing.T) {
	for strategy, broken := range map[string]string{
		"manager": `ALTER TABLE users RENAME COLUMN manager_id TO manager_gone`,
		"owner":   `ALTER TABLE entitlement_metadata RENAME COLUMN owner_id TO owner_gone`,
	} {
		t.Run(strategy, func(t *testing.T) {
			s, campaignID, cleanup := launchFixture(t)
			if s == nil {
				return
			}
			defer cleanup()
			ctx := orgctx.WithBypassRLS(context.Background())
			if _, err := s.db.Pool.Exec(ctx, `UPDATE attestation_campaigns SET reviewer_strategy = $2 WHERE id = $1`,
				campaignID, strategy); err != nil {
				t.Fatalf("set the strategy: %v", err)
			}
			if _, err := s.db.Pool.Exec(ctx, broken); err != nil {
				t.Fatalf("break the lookup: %v", err)
			}
			if w := launch(t, s, campaignID); w.Code != http.StatusInternalServerError {
				t.Errorf("launch: %d %s, want 500", w.Code, w.Body)
			}
			if got := campaignStatus(t, s, campaignID); got != "draft" || countItems(t, s, campaignID) != 0 {
				t.Errorf("the campaign is %q with %d items, want draft with 0", got, countItems(t, s, campaignID))
			}
		})
	}
}
