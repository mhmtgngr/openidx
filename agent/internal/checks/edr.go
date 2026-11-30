package checks

import (
	"context"
	"fmt"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// edrServiceNames are what each endpoint detection product runs as, by
// system: Windows service names, and process names elsewhere. A product with
// no names on a system is not judged there (the result says so) rather than
// failed on a guess; an administrator who knows the exact name can list it in
// "services". Names come from the vendors' documentation; verify them on a
// test device before making the check critical.
var edrServiceNames = map[string]map[string][]string{
	"windows": {
		"defender_for_endpoint": {"Sense"},
		"crowdstrike":           {"CSFalconService"},
		"sentinelone":           {"SentinelAgent"},
		"elastic_defend":        {"ElasticEndpoint"},
		"cortex_xdr":            {"cyserver"},
	},
	"linux": {
		"defender_for_endpoint": {"wdavdaemon"},
		"crowdstrike":           {"falcon-sensor"},
		"sentinelone":           {"s1-agent"},
		"elastic_defend":        {"elastic-endpoint"},
	},
	"darwin": {
		"defender_for_endpoint": {"wdavdaemon"},
		"crowdstrike":           {"com.crowdstrike.falcon.Agent"},
		"sentinelone":           {"sentineld"},
		"elastic_defend":        {"elastic-endpoint"},
	},
}

// EDRCheck passes when one of the named products, or one of the named
// services, is running. It only reads whether a service or process runs; it
// never talks to the product.
type EDRCheck struct {
	// names and running replace the system's in tests.
	names   map[string][]string
	running func(ctx context.Context, names []string) (map[string]bool, error)
}

// Name implements Check.
func (c *EDRCheck) Name() string { return "edr" }

// Run implements Check.
func (c *EDRCheck) Run(ctx context.Context, params map[string]interface{}) *CheckResult {
	switch runtime.GOOS {
	case "windows", "linux", "darwin":
	default:
		return &CheckResult{Status: StatusWarn, Score: 0.5, Unsupported: true,
			Message: "endpoint detection is not checked on " + runtime.GOOS,
			Details: map[string]interface{}{"os": runtime.GOOS}}
	}
	names := c.names
	if names == nil {
		names = edrServiceNames[runtime.GOOS]
	}
	look := c.running
	if look == nil {
		look = edrRunning
	}
	products := stringList(params["products"])
	var services []string
	for _, n := range stringList(params["services"]) {
		if serviceName.MatchString(n) {
			services = append(services, n)
		}
	}

	var want []string
	var unknown []string
	for _, p := range products {
		if n := names[p]; len(n) > 0 {
			want = append(want, n...)
		} else {
			unknown = append(unknown, p)
		}
	}
	want = append(want, services...)
	details := map[string]interface{}{"os": runtime.GOOS, "products": products}
	if len(want) == 0 {
		msg := "no endpoint detection product or service is named for this system"
		if len(unknown) > 0 {
			msg = fmt.Sprintf("%s cannot be recognised on %s; name its service in the check", strings.Join(unknown, ", "), runtime.GOOS)
		}
		return edrNotMeasured(msg, details)
	}
	found, err := look(ctx, want)
	if err != nil {
		return &CheckResult{Status: StatusError, Message: fmt.Sprintf("could not read the running services: %v", err), Details: details}
	}
	var seen []string
	for _, n := range want {
		if found[n] {
			seen = append(seen, n)
		}
	}
	sort.Strings(seen)
	details["running"] = seen
	if len(seen) > 0 {
		return &CheckResult{Status: StatusPass, Score: 1, Message: "endpoint detection running: " + strings.Join(seen, ", "), Details: details}
	}
	return &CheckResult{
		Status: StatusFail, Message: "no named endpoint detection product is running", Details: details,
		Remediation: "Start or reinstall your organization's endpoint protection, or ask IT.",
	}
}

// serviceName is what a named service may look like (the server enforces the
// same): nothing that reads as an option or a path.
var serviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// stringList reads a JSON list of strings, ignoring anything else.
func stringList(v interface{}) []string {
	raw, _ := v.([]interface{})
	var out []string
	for _, x := range raw {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// edrNotMeasured is the answer when the check has nothing to look for: no
// product or service is named for this system. That is a gap in what the
// administrator configured, not in the platform (the GOOS switch at the top
// of Run is the platform's), so it lives outside Run, where the posture
// coverage map (tools/posturevocab) reads only platform declines. It is still
// Unsupported: nothing was measured, and a gap must not count as a pass.
func edrNotMeasured(msg string, details map[string]interface{}) *CheckResult {
	return &CheckResult{Status: StatusWarn, Score: 0.5, Unsupported: true, Message: msg, Details: details}
}
