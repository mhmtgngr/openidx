package access

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// The orphan check offers to tear a service down, so it must know every kind the
// platform provisions, not only a route's.
func TestTheOrphanCheckKnowsEveryProvisionedService(t *testing.T) {
	f := newExternalPamFixture(t)
	entry := f.entry("orph", "ssh", "ziti", 22, "{}")
	pam := pamZitiServiceName(entry)
	f.exec(`UPDATE pam_entries SET ziti_service_name = $2 WHERE id = $1`, entry, pam)
	recorded, mcp := "openidx-recorded-"+f.suffix, "openidx-mcp-"+f.suffix
	// As the Ziti services page records one, with no description given.
	f.exec(`INSERT INTO ziti_services (ziti_id, name, description, host, port, org_id) VALUES ($1, $2, '', 'h.example.test', 80, $3)`,
		"zs-"+f.suffix, recorded, f.org)
	// The mirror's record of a service whose route is gone.
	gone := "openidx-gone-" + f.suffix
	if _, err := upsertMirrorService(f.octx(), f.db, "zg-"+f.suffix, gone, "h.example.test", 80, f.org); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO mcp_servers (org_id, name, ziti_service) VALUES ($1, $2, $2)`, f.org, mcp)
	t.Cleanup(func() {
		f.exec(`DELETE FROM ziti_services WHERE name IN ($1, $2)`, recorded, gone)
		f.exec(`DELETE FROM mcp_servers WHERE name = $1`, mcp)
	})
	left := pamZitiServiceName("8a1f0c52-6f0e-4a53-9d0b-0c6f3f0f7a11")
	stray := "openidx-stray-" + f.suffix

	ctrl := &fakeController{}
	for _, n := range []string{pam, recorded, mcp, left, stray, gone} {
		ctrl.services = append(ctrl.services, ZitiServiceInfo{ID: "id-" + n, Name: n})
	}
	zm, stop := newFakeZiti(t, ctrl, f.db)
	t.Cleanup(stop)
	zm.logger = zap.NewNop()
	f.svc.zitiProvider = newZitiProviderWith(zm)

	var check Check
	for _, c := range registerChecks(f.svc) {
		if c.ID() == "ziti-orphan" {
			check = c
		}
	}
	found, err := check.Detect(f.octx())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, fd := range found {
		got = append(got, fd.Subject)
	}
	slices.Sort(got)
	want := []string{left, stray, gone}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		out, _ := json.Marshal(found)
		t.Errorf("orphans %v, want %s only: %s", got, strings.Join(want, ", "), out)
	}
}
