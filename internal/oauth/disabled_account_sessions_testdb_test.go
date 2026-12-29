package oauth

import (
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/identity"
	"github.com/openidx/openidx/internal/provisioning"
	"github.com/openidx/openidx/internal/risk"
)

// A path that disables an account ends what the account is signed in to:
// its sessions and every refresh token, those bound to no session included. So
// enabling the account again signs nobody back in. Another person's session is
// untouched. The admin service's paths and the offboarding have tests in their
// own packages.
func TestDisablingAnAccountEndsItsSessionsAndRefreshTokens(t *testing.T) {
	f := newSessionEndFixture(t)

	paths := map[string]func(t *testing.T, user string){
		"lifecycle workflow": func(t *testing.T, user string) {
			wf := &identity.LifecycleWorkflow{Name: "leaver-" + user, EventType: "leaver", TriggerType: "manual", Enabled: true,
				Actions: []map[string]interface{}{{"type": "disable_user"}}}
			if err := f.ids.CreateLifecycleWorkflow(f.orgCtx, wf); err != nil {
				t.Fatal(err)
			}
			done, err := f.ids.ExecuteLifecycleWorkflow(f.orgCtx, wf.ID, user, "")
			if err != nil || done.Status != "completed" {
				t.Fatalf("run the workflow: %+v, %v", done, err)
			}
		},
		"account edit": func(t *testing.T, user string) {
			u, err := f.ids.GetUser(f.orgCtx, user)
			if err != nil {
				t.Fatal(err)
			}
			u.Enabled, u.Active = false, false
			if err := f.ids.UpdateUser(f.orgCtx, u); err != nil {
				t.Fatal(err)
			}
		},
		"SCIM deactivation": func(t *testing.T, user string) {
			svc := provisioning.NewService(f.db, f.rc, f.cfg, zap.NewNop())
			if _, err := svc.UpdateSCIMUser(f.orgCtx, user, &provisioning.SCIMUser{UserName: "scim-" + user,
				Emails: []provisioning.SCIMEmail{{Value: user + "@example.test", Primary: true}}}); err != nil {
				t.Fatal(err)
			}
		},
		"risk engine lock": func(t *testing.T, user string) {
			if err := risk.NewService(f.db, f.rc, zap.NewNop()).RemediateAccountLock(f.orgCtx, user); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, disable := range paths {
		t.Run(name, func(t *testing.T) {
			user, other := f.seedUser(t, "leaver "+name), f.seedUser(t, "stays "+name)
			session, bound := f.newSession(t, user)
			unbound := f.mintRefresh(t, user, "")
			_, others := f.newSession(t, other)

			disable(t, user)

			var enabled bool
			if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT enabled FROM users WHERE id = $1`, user).Scan(&enabled); err != nil || enabled {
				t.Fatalf("the account is not disabled (enabled=%v, %v); the test would prove nothing", enabled, err)
			}
			var live int
			if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT count(*) FROM sessions WHERE id = $1 AND COALESCE(revoked, false) = false`, session).Scan(&live); err != nil {
				t.Fatal(err)
			}
			if live != 0 {
				t.Error("the session is alive")
			}
			f.setEnabled(t, user, true)
			f.ended(t, bound, "the session's device")
			f.ended(t, unbound, "the device bound to no session")
			f.refreshes(t, others, "another person's refresh token")
		})
	}
}
