package access

import (
	"net/http"
	"testing"
)

// Two people who ask for an exclusive entry at the same moment both pass the
// gate's look at the ledger; one of them gets the credential.
func TestAnExclusiveEntryIsNotHandedToTwoPeopleAtOnce(t *testing.T) {
	f := newPamRevealFixture(t)
	entry := f.entry("db-root", f.secret("db-root-race", "hunter2"), "", true)
	f.exec(`UPDATE pam_entries SET exclusive_checkout = true WHERE id = $1`, entry)

	people := []string{pamAdmin, pamViewer}
	for _, who := range people {
		if ok, _, body := f.svc.pamCheckoutGate(f.ctx, pamOrg, entry, who, "reveal", "test"); !ok {
			t.Fatalf("the gate refused %s with nobody holding the entry: %v", who, body)
		}
	}
	results := make(chan string, len(people))
	for _, who := range people {
		go func() {
			_, holder, err := f.svc.pamClaimCheckout(f.ctx, pamOrg, entry, who, "reveal", "test")
			if err != nil {
				holder = err.Error()
			}
			results <- holder
		}()
	}
	a, b := <-results, <-results
	if (a == "") == (b == "") {
		t.Errorf("holders named to the two callers: %q and %q, want exactly one lease", a, b)
	}
}

// A reveal that fails hands out nothing, so it holds nothing.
func TestAFailedRevealLeavesNoLease(t *testing.T) {
	f := newPamRevealFixture(t)
	secret := f.secret("db-root-gone", "hunter2")
	entry := f.entry("db-root", secret, "", true)
	f.exec(`UPDATE pam_entries SET exclusive_checkout = true WHERE id = $1`, entry)
	f.exec(`DELETE FROM vault_secret_versions WHERE secret_id = $1`, secret)
	if w := f.revealAs(entry, pamAdmin, admin, `{"reason":"x"}`); w.Code == http.StatusOK {
		t.Fatalf("revealed: %s", w.Body.String())
	}
	var live int
	if err := f.svc.db.Pool.QueryRow(f.ctx, `SELECT count(*) FROM pam_active_checkouts WHERE entry_id = $1 AND status = 'active'`, entry).Scan(&live); err != nil || live != 0 {
		t.Errorf("%d live leases after a failed reveal (%v)", live, err)
	}
}
