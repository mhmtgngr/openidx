package oauth

import (
	"os"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/identity"
)

// The policy a new installation gets asks administrators for a second factor
// and leaves everyone else alone. The statement is read out of the chart's
// first-setup.sql, and scripts/lib/compose-install.sh has to carry the same.
func TestAFreshInstallAsksAdministratorsForASecondFactor(t *testing.T) {
	f := newMFAGraceFixture(t)
	exec := func(sql string, args ...interface{}) {
		t.Helper()
		if _, err := f.db.Pool.Exec(f.orgCtx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	statement := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i := strings.Index(s, "INSERT INTO mfa_policies")
		if i < 0 {
			t.Fatalf("%s adds no policy", path)
		}
		return s[i : i+strings.Index(s[i:], ";")]
	}
	const admin = "00000000-0000-0000-0000-000000000001"
	chart := statement("../../deployments/kubernetes/helm/openidx/files/first-setup.sql")
	compose := strings.ReplaceAll(statement("../../scripts/lib/compose-install.sh"), "$ADMIN_ID", admin)
	if chart != compose {
		t.Fatalf("the chart and Compose add different policies:\n%s\n---\n%s", chart, compose)
	}

	exec(`DELETE FROM mfa_policies WHERE org_id = $1`, f.org)
	exec(`UPDATE users SET password_changed_at = NOW() WHERE id = $1`, admin)
	count := func() (n int) {
		t.Helper()
		if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT count(*) FROM mfa_policies WHERE org_id = $1`, f.org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec(chart)
	if n := count(); n != 0 {
		t.Fatalf("an installation already in use got %d policies", n)
	}
	exec(`UPDATE users SET password_changed_at = NULL WHERE id = $1`, admin)
	exec(chart)
	exec(chart)
	if n := count(); n != 1 {
		t.Fatalf("a new installation has %d policies, want 1", n)
	}

	asked := func(id string) *identity.MFAPolicy {
		t.Helper()
		_, p, err := f.s.identityService.IsMFARequired(f.orgCtx, id, "203.0.113.7", identity.SignInContext{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := asked(admin); p == nil || p.GracePeriodHours != 72 || len(p.RequiredMethods) != 3 {
		t.Errorf("the administrator is under %+v, want the installed policy", p)
	}
	var other string
	if err := f.db.Pool.QueryRow(f.orgCtx, `INSERT INTO users (username, email, first_name, last_name, enabled, org_id)
		VALUES ('plain-'||$2, 'plain-'||$2||'@example.test', 'P', 'L', true, $1) RETURNING id::text`, f.org, f.suffix).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if p := asked(other); p != nil {
		t.Errorf("a person without the role is under %+v", p)
	}
}
