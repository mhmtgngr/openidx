package checks

import (
	"context"
	"errors"
	"testing"
)

// The edr check passes when any named product, or any named service, is
// running; it never says more than it saw: a product it has no names for on
// this system is not a failure but a check that could not run (an error, so
// the device is not called compliant on it), and a lookup that failed is an
// error.
func TestEDRCheck(t *testing.T) {
	running := func(names ...string) func(context.Context, []string) (map[string]bool, error) {
		return func(_ context.Context, want []string) (map[string]bool, error) {
			out := map[string]bool{}
			for _, w := range want {
				for _, n := range names {
					if w == n {
						out[w] = true
					}
				}
			}
			return out, nil
		}
	}
	names := map[string][]string{"crowdstrike": {"CSFalconService"}, "sentinelone": {"SentinelAgent"}}
	for _, tc := range []struct {
		name   string
		params map[string]interface{}
		look   func(context.Context, []string) (map[string]bool, error)
		status Status
		unsupp bool
	}{
		{"named product running", map[string]interface{}{"products": []interface{}{"crowdstrike"}}, running("CSFalconService"), StatusPass, false},
		{"one of two products running", map[string]interface{}{"products": []interface{}{"crowdstrike", "sentinelone"}}, running("SentinelAgent"), StatusPass, false},
		{"named product not running", map[string]interface{}{"products": []interface{}{"crowdstrike"}}, running(), StatusFail, false},
		{"custom service running", map[string]interface{}{"services": []interface{}{"acme-edr"}}, running("acme-edr"), StatusPass, false},
		{"custom service not running", map[string]interface{}{"services": []interface{}{"acme-edr"}}, running(), StatusFail, false},
		{"a product with no names here", map[string]interface{}{"products": []interface{}{"cortex_xdr"}}, running(), StatusError, false},
		{"nothing named", map[string]interface{}{}, running(), StatusError, false},
		{"a service name that reads as an option is ignored", map[string]interface{}{"services": []interface{}{"-U", "../x"}}, running("-U", "../x"), StatusError, false},
		{"the lookup failed", map[string]interface{}{"products": []interface{}{"crowdstrike"}},
			func(context.Context, []string) (map[string]bool, error) { return nil, errors.New("access denied") }, StatusError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &EDRCheck{names: names, running: tc.look}
			res := c.Run(context.Background(), tc.params)
			if res.Status != tc.status || res.Unsupported != tc.unsupp {
				t.Errorf("got %s (unsupported %v): %s; want %s", res.Status, res.Unsupported, res.Message, tc.status)
			}
		})
	}
	if (&EDRCheck{}).Name() != "edr" {
		t.Error("name")
	}
}

// Every product the server lets an administrator name is known to the agent,
// on at least one system.
func TestEDRProductsAreKnown(t *testing.T) {
	for _, p := range []string{"defender_for_endpoint", "crowdstrike", "sentinelone", "elastic_defend", "cortex_xdr"} {
		known := false
		for _, osNames := range edrServiceNames {
			if len(osNames[p]) > 0 {
				known = true
			}
		}
		if !known {
			t.Errorf("%s has no service names on any system", p)
		}
	}
}
