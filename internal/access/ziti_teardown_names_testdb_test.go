package access

import (
	"slices"
	"testing"
)

// Removing a service removes its own policies, by their exact names: not those
// of a service whose name merely ends the same way.
func TestTeardownRemovesOnlyThatServicesPolicies(t *testing.T) {
	f := newExternalPamFixture(t)
	corp := "corp" + f.suffix
	longer, proxied := "shop-"+corp, corp+"-proxy"
	// A LIKE pattern would read "_" as any character.
	like, twin := "a_b"+f.suffix, "axb"+f.suffix

	own := []string{"openidx-bind-" + corp, "openidx-dial-" + corp, "openidx-orgdial-" + corp,
		"openidx-bind-" + like}
	kept := []string{"openidx-bind-" + longer, "openidx-dial-" + longer, "openidx-orgdial-" + longer,
		"openidx-dial-" + proxied, "openidx-bind-" + twin}
	ctrl := &fakeController{services: []ZitiServiceInfo{{ID: "zs-longer", Name: longer}}}
	for i, name := range append(slices.Clone(own), kept...) {
		id := "p" + f.suffix + "-" + string(rune('a'+i))
		ctrl.policies = append(ctrl.policies, ZitiServicePolicyInfo{ID: id, Name: name, Type: "Dial"})
		f.exec(`INSERT INTO ziti_service_policies (ziti_id, name, policy_type, org_id) VALUES ($1, $2, 'Dial', $3)`,
			id, name, f.org)
	}
	t.Cleanup(func() {
		f.exec(`DELETE FROM ziti_service_policies WHERE ziti_id LIKE $1`, "p"+f.suffix+"-%")
	})
	// "corp-proxy" is a service of its own, so "openidx-dial-corp-proxy" is its.
	ctrl.services = append(ctrl.services, ZitiServiceInfo{ID: "zs-proxied", Name: proxied})
	zm, stop := newFakeZiti(t, ctrl, f.db)
	t.Cleanup(stop)

	zm.teardownZitiService(f.octx(), "zs-corp", corp)
	zm.teardownZitiService(f.octx(), "zs-like", like)

	var onController []string
	for _, p := range ctrl.policies {
		onController = append(onController, p.Name)
	}
	slices.Sort(onController)
	want := slices.Sorted(slices.Values(kept))
	if !slices.Equal(onController, want) {
		t.Errorf("controller policies left %v, want %v", onController, want)
	}
	for _, name := range want {
		if f.scalar(`SELECT count(*)::text FROM ziti_service_policies WHERE name = $1`, name) != "1" {
			t.Errorf("the row recording %s was removed", name)
		}
	}
	for _, name := range own {
		if f.scalar(`SELECT count(*)::text FROM ziti_service_policies WHERE name = $1`, name) != "0" {
			t.Errorf("the row recording %s was left", name)
		}
	}
}

// With no service of that name, a route's "-proxy" dial policy is its own.
func TestTeardownRemovesTheProxyDialPolicy(t *testing.T) {
	f := newExternalPamFixture(t)
	svc := "wiki" + f.suffix
	name := "openidx-dial-" + svc + "-proxy"
	f.exec(`INSERT INTO ziti_service_policies (ziti_id, name, policy_type, org_id) VALUES ($1, $2, 'Dial', $3)`,
		"px"+f.suffix, name, f.org)
	ctrl := &fakeController{policies: []ZitiServicePolicyInfo{{ID: "px" + f.suffix, Name: name, Type: "Dial"}}}
	zm, stop := newFakeZiti(t, ctrl, f.db)
	t.Cleanup(stop)
	zm.teardownZitiService(f.octx(), "zs-wiki", svc)
	if len(ctrl.policies) != 0 || f.scalar(`SELECT count(*)::text FROM ziti_service_policies WHERE name = $1`, name) != "0" {
		t.Errorf("the service's proxy dial policy was left: %v", ctrl.policies)
	}
}

// Teardown by name removes the same policies: the organization's and the access
// proxy's dial with the rest, and nothing of another service.
func TestTeardownByNameRemovesThatServicesDialPolicies(t *testing.T) {
	f := newExternalPamFixture(t)
	svc, other := "mail"+f.suffix, "chat"+f.suffix
	own := []string{"openidx-bind-" + svc, "openidx-dial-" + svc, "openidx-orgdial-" + svc,
		"openidx-dial-" + svc + "-proxy"}
	kept := []string{"openidx-orgdial-x-" + svc, "openidx-bind-" + other, "openidx-dial-" + other,
		"openidx-orgdial-" + other, "openidx-dial-" + other + "-proxy"}
	run := func(services []ZitiServiceInfo, service string, names []string) []string {
		ctrl := &fakeController{services: services}
		for i, name := range names {
			ctrl.policies = append(ctrl.policies, ZitiServicePolicyInfo{ID: "p" + string(rune('a'+i)), Name: name, Type: "Dial"})
		}
		zm, stop := newFakeZiti(t, ctrl, f.db)
		defer stop()
		if err := zm.TeardownZitiServiceByName(f.octx(), service); err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, p := range ctrl.policies {
			left = append(left, p.Name)
		}
		slices.Sort(left)
		return left
	}

	left := run(nil, svc, append(slices.Clone(own), kept...))
	if want := slices.Sorted(slices.Values(kept)); !slices.Equal(left, want) {
		t.Errorf("policies left %v, want %v", left, want)
	}
	// With a service named "<svc>-proxy", its dial policy is that service's.
	proxied := "openidx-dial-" + svc + "-proxy"
	left = run([]ZitiServiceInfo{{ID: "zs-p", Name: svc + "-proxy"}}, svc, []string{proxied, "openidx-orgdial-" + svc})
	if !slices.Equal(left, []string{proxied}) {
		t.Errorf("policies left %v, want only %s", left, proxied)
	}
}
