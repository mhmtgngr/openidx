package agent

import (
	"time"

	"github.com/openidx/openidx/agent/internal/checks"
)

// The device's own reading of its posture, kept by the agent after each
// cycle so the person at the device can be told what is wrong and how to fix
// it. The server computes its own verdict from the same report; this one
// exists because nothing on the device used to look at the results at all:
// they were reported and forgotten, and a machine failing a critical check
// carried on as if nothing were wrong until an administrator noticed.

// Compliance values of a PostureSummary.
const (
	// ComplianceNonCompliant: a critical check failed. Privileged launches
	// from the tray are refused until it passes.
	ComplianceNonCompliant = "non_compliant"
	// ComplianceAtRisk: a high-severity check failed.
	ComplianceAtRisk = "at_risk"
	// ComplianceCompliant: something was examined and nothing failed.
	ComplianceCompliant = "compliant"
	// ComplianceUnknown: nothing could be examined, or only checks that
	// errored or are not implemented here ran.
	ComplianceUnknown = "unknown"
)

// PostureIssue is one check that did not pass, as the person is told it.
type PostureIssue struct {
	Check       string `json:"check"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// PostureSummary is the outcome of one posture cycle.
type PostureSummary struct {
	Compliance string         `json:"compliance"`
	Issues     []PostureIssue `json:"issues,omitempty"`
	// EnforcementPolicy is what the server's config said ("enforce",
	// "block" for a suspended device, or empty from an older server).
	EnforcementPolicy string    `json:"enforcement_policy,omitempty"`
	CheckedAt         time.Time `json:"checked_at"`
}

// ComplianceOf is the one reading of a set of results, used by the service and
// by the control API, so the tray and the app cannot say different things about
// the same device.
//
// Only a check that ran and FAILED counts against the device: an error or an
// unsupported check is not a fact about it, and calling it non-compliant would
// block launches for a reason that is not the person's to fix. For the same
// reason such a device is not called compliant either: part of it was not
// looked at. A warning is a measurement, and does not deny compliance.
func ComplianceOf(results []checks.EngineResult) string {
	var measured, failed, unanswered int
	atRisk := false
	for _, r := range results {
		switch {
		case r.Result == nil || r.Result.Unsupported:
			unanswered++
		case r.Result.Status == checks.StatusFail:
			failed++
			switch r.Severity {
			case "critical":
				return ComplianceNonCompliant
			case "high":
				atRisk = true
			}
		case r.Result.Status == checks.StatusPass, r.Result.Status == checks.StatusWarn:
			measured++
		default:
			unanswered++
		}
	}
	switch {
	case atRisk:
		return ComplianceAtRisk
	case measured > 0 && failed == 0 && unanswered == 0:
		return ComplianceCompliant
	default:
		return ComplianceUnknown
	}
}

// summarizePosture reads one cycle's results: the verdict, and what the person
// may want to know about each check that did not pass.
func summarizePosture(results []checks.EngineResult, policy string, at time.Time) PostureSummary {
	out := PostureSummary{Compliance: ComplianceOf(results), EnforcementPolicy: policy, CheckedAt: at}
	for _, r := range results {
		if r.Result == nil {
			continue
		}
		res := r.Result
		if res.Status == checks.StatusPass || res.Unsupported {
			continue
		}
		out.Issues = append(out.Issues, PostureIssue{
			Check:       r.CheckType,
			Severity:    r.Severity,
			Status:      string(res.Status),
			Message:     res.Message,
			Remediation: res.Remediation,
		})
	}
	return out
}
