package access

import (
	"context"
	"testing"

	"go.uber.org/zap"
)

// With per-organization attributes on, the openidx-orgdial- policy grants every
// identity of the organization Dial. Where the dial policy is narrowed to an
// application's people, that grant is not written, and one left is removed.
func TestNoPerOrgDialGrantWhereAssignmentNarrowsTheDial(t *testing.T) {
	const org = "00000000-0000-0000-0000-000000000010"
	for _, tc := range []struct {
		name      string
		flag      bool
		published bool
		app       string
		want      bool
	}{
		{"a published route", false, true, "0a0a0a0a-0000-0000-0000-000000000001", false},
		{"a published route with no application", false, true, "", false},
		{"an application's route under the flag", true, false, "0a0a0a0a-0000-0000-0000-000000000001", false},
		{"an application's route, flag off", false, false, "0a0a0a0a-0000-0000-0000-000000000001", true},
		{"a route with no application, under the flag", true, false, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeController{policies: []ZitiServicePolicyInfo{{ID: "left", Name: "openidx-orgdial-wiki", Type: "Dial",
				IdentityRoles: []string{"#" + orgMarkerAttr(org)}, ServiceRoles: []string{"#wiki"}}}}
			zm, stop := newFakeZiti(t, f, nil)
			t.Cleanup(stop)
			rec := NewZitiReconciler(nil, zap.NewNop(), newZitiProviderWith(zm), "").
				SetAssignmentEnforce(tc.flag).SetPerOrgAttributes(true)
			d := DesiredRoute{OrgID: org, ServiceName: "wiki", RequiresApplication: tc.published, ApplicationID: tc.app}
			if err := rec.ensurePolicies(context.Background(), zm, d); err != nil {
				t.Fatal(err)
			}
			got := false
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, p := range f.policies {
				got = got || p.Name == "openidx-orgdial-wiki"
			}
			if got != tc.want {
				t.Errorf("the organization-wide dial grant is present: %v, want %v", got, tc.want)
			}
		})
	}
}
