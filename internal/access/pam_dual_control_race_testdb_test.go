package access

import (
	"testing"
	"time"
)

// One approval by a second person opens the credential once, also when two
// requests ask for it at the same moment.
func TestADualControlApprovalIsSpentOnce(t *testing.T) {
	f := newPamRevealFixture(t)
	entry := f.entry("dual", f.secret("dual", "pw"), "", true)
	f.exec(`UPDATE pam_entries SET dual_control_required = true WHERE id = $1`, entry)
	f.exec(`INSERT INTO pam_checkout_authorizations (org_id, entry_id, requester_id, action, status, expires_at)
	        VALUES ($1, $2, $3, 'reveal', 'approved', NOW() + interval '5 minutes')`, pamOrg, entry, pamViewer)

	// Both requests find the row locked, so both have read it as approved by
	// the time either may write.
	tx, err := f.svc.db.Pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `SELECT 1 FROM pam_checkout_authorizations WHERE entry_id = $1 FOR UPDATE`, entry); err != nil {
		t.Fatal(err)
	}
	results := make(chan bool, 2)
	for range 2 {
		go func() {
			ok, _, _ := f.svc.pamCheckoutGate(f.ctx, pamOrg, entry, pamViewer, "reveal", "test")
			results <- ok
		}()
	}
	time.Sleep(500 * time.Millisecond)
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	opened := 0
	for range 2 {
		if <-results {
			opened++
		}
	}
	if opened != 1 {
		t.Errorf("one approval opened the credential %d times", opened)
	}
}
