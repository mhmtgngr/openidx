package access

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/diagnose"
)

// fakeProbe answers every probe with open and counts the calls per address.
// blind makes it answer "could not look".
type fakeProbe struct {
	open, blind bool
	calls       map[string]int
}

func (f *fakeProbe) probe(_ context.Context, host string, port int) (bool, bool) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[fmt.Sprintf("%s:%d", host, port)]++
	return f.open, !f.blind
}

func (f *fakeProbe) total() int {
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

func evidenceFor(t *testing.T, s *Service, userID string, roles []string, nodeID string) (*diagnose.AccessFacts, *diagnose.ServiceFacts, bool) {
	t.Helper()
	c, _ := assistContext("/api/v1/access/my/diagnose/target", userID, roles)
	acc, svc, ok, err := s.targetEvidence(c, assistOrgA, userID, nodeID)
	if err != nil {
		t.Fatalf("targetEvidence(%s): %v", nodeID, err)
	}
	return acc, svc, ok
}

func TestTargetEvidence(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	// add inserts one more entry, granted to assistUser, and returns its node id.
	n := 0
	add := func(typ, host, extraCols, extraVals string) string {
		t.Helper()
		n++
		id := fmt.Sprintf("44444444-0000-0000-0000-0000000d%04d", n)
		exec(`INSERT INTO pam_entries (id, org_id, name, entry_type, hostname, port`+extraCols+`)
		      VALUES ($1,$2,$3,$4,$5,22`+extraVals+`)`, id, assistOrgA, "extra-"+id[len(id)-4:], typ, host)
		exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, id, assistUser)
		return "pam:" + id
	}
	fresh := func(open bool) *fakeProbe {
		f := &fakeProbe{open: open}
		s.assistProbe = assistProbes{probe: f.probe}
		return f
	}

	t.Run("GrantedEntry", func(t *testing.T) {
		fresh(true)
		acc, svc, ok := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted)
		if !ok || !acc.Assigned || acc.ApprovalRequired || acc.ModeratorRequired || acc.StepUpRequired {
			t.Errorf("access = %+v ok=%v", acc, ok)
		}
		if !svc.Exists || !svc.HasTerminator || !svc.DialAllowed || !svc.CredentialMissing || svc.PortOpen == nil || !*svc.PortOpen {
			t.Errorf("service = %+v", svc)
		}
	})
	t.Run("NoGrantIsNotAssigned", func(t *testing.T) {
		fresh(true)
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entHidden); acc.Assigned {
			t.Errorf("no grant, yet assigned")
		}
	})
	t.Run("ViewOnlyIsNotAssignedAndNotProbed", func(t *testing.T) {
		f := fresh(true)
		acc, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entViewOnly)
		if acc.Assigned {
			t.Errorf("a grant to view is not a grant to connect")
		}
		if f.total() != 0 || svc.PortOpen != nil {
			t.Errorf("the server dialed a target the person may not connect to (%d probes)", f.total())
		}
	})
	t.Run("CouldNotLookIsPartialAndNotRemembered", func(t *testing.T) {
		f := fresh(true)
		f.blind = true
		for i := 0; i < 2; i++ {
			if _, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted); svc.PortOpen != nil || !svc.Partial {
				t.Fatalf("a probe that could not look reported %v partial=%v", svc.PortOpen, svc.Partial)
			}
		}
		if f.calls["198.51.100.17:3389"] != 2 {
			t.Errorf("a failed look was remembered: %d calls", f.calls["198.51.100.17:3389"])
		}
	})
	t.Run("StepUpFailsOnlyWhereTheLaunchWouldRefuse", func(t *testing.T) {
		fresh(true)
		defer func() { s.config = nil }()
		s.config = &config.Config{StepUpGate: "observe"}
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted); acc.StepUpRequired {
			t.Errorf("observe lets the launch through, yet the rung fails")
		}
		s.config = &config.Config{StepUpGate: "enforce"}
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted); !acc.StepUpRequired {
			t.Errorf("enforce refuses a caller with no fresh factor, yet the rung passes")
		}
	})
	t.Run("ZTNAEnforcedDirectEntryIsNotCalledFine", func(t *testing.T) {
		fresh(true)
		defer func() { s.config = nil }()
		s.config = &config.Config{PAMRequireZTNA: "enforce"}
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted); !acc.Partial {
			t.Errorf("a direct entry under an enforced overlay rule reads as fully judged")
		}
	})
	t.Run("ExternalCallerIsNotCalledFine", func(t *testing.T) {
		fresh(true)
		defer func() { s.config = nil }()
		s.config = &config.Config{PAMDeviceGate: "enforce"}
		var vendor, ext string
		if err := s.db.Pool.QueryRow(ctx, `INSERT INTO vendor_organizations (org_id, name) VALUES ($1,'Acme evidence') RETURNING id::text`, assistOrgA).Scan(&vendor); err != nil {
			t.Fatal(err)
		}
		if err := s.db.Pool.QueryRow(ctx, `
			INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at)
			VALUES ($1,'evidence-vendor','evidence-vendor@supplier.example.test','external',$2,$3, NOW() + interval '30 days')
			RETURNING id::text`, assistOrgA, vendor, assistUser).Scan(&ext); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, entGranted, ext)
		acc, _, _ := evidenceFor(t, s, ext, []string{"user"}, "pam:"+entGranted)
		if !acc.Assigned || !acc.ApprovalRequired || !acc.Partial || acc.DeviceTrustRequired {
			t.Errorf("external = %+v", acc)
		}
	})
	t.Run("AdminBypass", func(t *testing.T) {
		fresh(true)
		acc, _, _ := evidenceFor(t, s, assistOther, []string{"admin"}, "pam:"+entApproval)
		if !acc.Assigned || acc.ApprovalRequired {
			t.Errorf("admin = %+v", acc)
		}
	})
	t.Run("Approval", func(t *testing.T) {
		fresh(true)
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entApproval); !acc.Assigned || !acc.ApprovalRequired {
			t.Errorf("approval entry = %+v", acc)
		}
	})
	t.Run("Moderator", func(t *testing.T) {
		fresh(true)
		id := add("ssh", "198.51.100.40", ", require_moderator", ", true")
		if acc, _, _ := evidenceFor(t, s, assistUser, []string{"user"}, id); !acc.ModeratorRequired {
			t.Errorf("moderated entry = %+v", acc)
		}
	})
	t.Run("CredentialPresent", func(t *testing.T) {
		fresh(true)
		id := add("ssh", "198.51.100.41", ", username", ", 'svc'")
		if _, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, id); svc.CredentialMissing {
			t.Errorf("an entry with a user name is not missing its credential")
		}
	})
	t.Run("PortClosedAndCached", func(t *testing.T) {
		f := fresh(false)
		for i := 0; i < 3; i++ {
			if _, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entGranted); svc.PortOpen == nil || *svc.PortOpen {
				t.Fatalf("closed port reported as %v", svc.PortOpen)
			}
		}
		if f.calls["198.51.100.17:3389"] != 1 {
			t.Errorf("probed %d times in five minutes, want 1", f.calls["198.51.100.17:3389"])
		}
	})
	t.Run("ProbeLimitIsPerUser", func(t *testing.T) {
		f := fresh(true)
		var last *diagnose.ServiceFacts
		for i := 0; i < maxProbesPerUser+1; i++ {
			id := add("ssh", fmt.Sprintf("198.51.100.%d", 100+i), "", "")
			_, last, _ = evidenceFor(t, s, assistUser, []string{"user"}, id)
		}
		if last.PortOpen != nil || !last.Partial || f.total() != maxProbesPerUser || maxProbesPerUser != 20 {
			t.Errorf("after the limit: PortOpen=%v probes=%d", last.PortOpen, f.total())
		}
		// Someone else is not held to this person's count.
		if _, svc, _ := evidenceFor(t, s, assistOther, []string{"admin"}, "pam:"+entByGroup); svc.PortOpen == nil {
			t.Errorf("another person's first probe was refused")
		}
	})
	t.Run("ZitiReachIsNotProbed", func(t *testing.T) {
		f := fresh(true)
		id := add("ssh", "198.51.100.42", ", reach_mode", ", 'ziti'")
		if _, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, id); svc.PortOpen != nil || f.total() != 0 || !svc.Partial {
			t.Errorf("overlay entry: probed=%v partial=%v, %d calls", svc.PortOpen, svc.Partial, f.total())
		}
	})
	t.Run("WebsiteHasNothingToDialOrSignIn", func(t *testing.T) {
		f := fresh(false)
		id := add("website", "", ", url", ", 'https://intranet.example.org'")
		if _, svc, _ := evidenceFor(t, s, assistUser, []string{"user"}, id); svc.CredentialMissing || svc.PortOpen != nil || svc.Partial || f.total() != 0 {
			t.Errorf("website = %+v, %d probes", svc, f.total())
		}
	})
	t.Run("NotPam", func(t *testing.T) {
		if _, _, ok := evidenceFor(t, s, assistUser, []string{"user"}, "app:11111111-1111-1111-1111-111111111111"); ok {
			t.Errorf("an app node has no PAM evidence")
		}
	})
	t.Run("OtherOrgEntryIsNoEvidence", func(t *testing.T) {
		if _, _, ok := evidenceFor(t, s, assistUser, []string{"user"}, "pam:"+entOtherOrg); ok {
			t.Errorf("an entry of another organization answered")
		}
	})
}

// The real probe: an open port is open, a refused one is closed, and a look
// that was cut short is not an answer at all.
func TestDialProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if open, looked := dialProbe(context.Background(), "127.0.0.1", port); !open || !looked {
		t.Errorf("listening port: open=%v looked=%v", open, looked)
	}
	ln.Close()
	if open, looked := dialProbe(context.Background(), "127.0.0.1", port); open || !looked {
		t.Errorf("refused port: open=%v looked=%v", open, looked)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, looked := dialProbe(gone, "127.0.0.1", port); looked {
		t.Errorf("a cancelled look counted as an answer")
	}
	if _, looked := dialProbe(context.Background(), "no-such-host.invalid", 22); looked {
		t.Errorf("a name that does not resolve counted as a closed port")
	}
}
