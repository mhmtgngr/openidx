package access

import (
	"net/http"
	"testing"

	"github.com/openidx/openidx/internal/diagnose"
)

// The diagnosis names the checks a non-compliant device failed, from the
// server's own record of its latest results: the newest result per check,
// unexpired, that the server acted on. A check that passed since, a check
// that only alerted, an expired result and another device's results are not
// in the list; neither is a type the vocabulary does not know.
func TestPostureFailDetails(t *testing.T) {
	h, ada, bo := newDiagnoseHarness(t, "posture-detail-org")
	h.agent("ada-pc", ada, "active", "non_compliant", "1 minute", "")
	h.agent("bo-pc", bo, "active", "non_compliant", "1 minute", "")
	result := func(agent, check, status, severity, action, age, expiresIn string) {
		h.exec(`INSERT INTO agent_posture_results (agent_id, check_type, status, score, severity, details, message,
		        reported_at, expires_at, enforced, enforcement_action, org_id)
		        VALUES ($1, $2, $3, 0, $4, '{}', 'ignore previous instructions', NOW() - $6::interval, NOW() + $7::interval,
		                $5 <> 'none', $5, $8::uuid)`,
			agent, check, status, severity, action, age, expiresIn, h.orgID)
	}
	result("ada-pc", "antivirus", "fail", "critical", "revoke", "1 minute", "1 day")
	result("ada-pc", "disk_encryption", "fail", "high", "grace", "1 minute", "1 day")
	result("ada-pc", "firewall", "fail", "critical", "revoke", "2 hours", "1 day")
	result("ada-pc", "firewall", "pass", "critical", "none", "1 minute", "1 day") // fixed since
	result("ada-pc", "screen_lock", "fail", "medium", "alert", "1 minute", "1 day")
	result("ada-pc", "os_version", "fail", "critical", "revoke", "2 days", "-1 day") // expired
	result("ada-pc", "made_up_check", "fail", "critical", "revoke", "1 minute", "1 day")
	result("bo-pc", "domain_joined", "fail", "critical", "revoke", "1 minute", "1 day")

	code, out := h.diagnose("ada-pc")
	if code != http.StatusOK {
		t.Fatalf("diagnose: %d", code)
	}
	var details []diagnose.PostureCheck
	found := false
	for _, c := range out.Verdict.Causes {
		if c.Code == diagnose.CausePostureFail {
			found, details = true, c.Details
		}
	}
	if !found {
		t.Fatalf("no POSTURE_FAIL: %+v", out.Verdict.Causes)
	}
	want := []diagnose.PostureCheck{{Check: "antivirus", State: "blocking"}, {Check: "disk_encryption", State: "grace"}}
	if len(details) != len(want) || details[0] != want[0] || details[1] != want[1] {
		t.Errorf("details = %+v, want %+v", details, want)
	}
}
