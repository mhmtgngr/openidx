package oauth

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestSignInMetricCountsAttemptsOnly(t *testing.T) {
	for _, tc := range []struct{ category, action, status, method, outcome string }{
		{"security", "login_failed", "failure", "password", "failure"},
		{"security", "login", "success", "password", "success"},
		{"security", "mfa_failed", "failure", "mfa", "failure"},
		{"social_login", "login", "success", "social", "success"},
		{"security", "step_up_failed", "failure", "mfa", "failure"},
		{"security", "eam.mfa_failed", "failure", "mfa", "failure"},
		{"security", "login_blocked_country", "failure", "country", "failure"},
		{"sso", "sso_login", "failure", "sso", "failure"},
		{"sso", "sso_nonce_mismatch", "failure", "sso", "failure"},
		// Not attempts.
		{"security", "mfa_otp_sent", "success", "", ""},
		{"security", "logout", "success", "", ""},
		{"security", "magic_link_login", "mfa_required", "", ""},
		{"oauth", "login", "success", "", ""},
	} {
		method, outcome, ok := signInMetric(tc.category, tc.action, tc.status)
		if ok != (tc.method != "") || (ok && (method != tc.method || outcome != tc.outcome)) {
			t.Errorf("%s/%s/%s counted as %q %q %v", tc.category, tc.action, tc.status, method, outcome, ok)
		}
	}
}

func TestTokenGrantsAreCounted(t *testing.T) {
	for _, tc := range []struct {
		grant              string
		status             int
		operation, outcome string
		want               float64
	}{
		{"refresh_token", http.StatusBadRequest, "refresh", "failure", 1},
		{"refresh_token", http.StatusOK, "refresh", "success", 1},
		{"authorization_code", http.StatusOK, "issue", "success", 1},
		{grantTypeDeviceCode, http.StatusBadRequest, "issue", "failure", 0},
	} {
		counter := func() float64 {
			return counted(t, "openidx_token_operations_total", map[string]string{"operation": tc.operation, "outcome": tc.outcome})
		}
		before := counter()
		countTokenGrant(tc.grant, tc.status)
		if got := counter() - before; got != tc.want {
			t.Errorf("%s %d added %v to %s/%s, want %v", tc.grant, tc.status, got, tc.operation, tc.outcome, tc.want)
		}
	}
}

// logAuditEvent reads the organization from its context. On a fresh one the
// record of a tenant's sign-in lands in the default organization.
func TestNoAuditEventIsLoggedOnAFreshContext(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no sources found", err)
	}
	// One that puts the organization on the fresh context is fine.
	lost := regexp.MustCompile(`context\.WithTimeout\(context\.Background\(\)[^\n]*\n\s*defer cancel\(\)\s*s\.logAuditEvent\((?:ctx|bg),`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range lost.FindAllIndex(src, -1) {
			t.Errorf("%s:%d logs an audit event without the request's organization", file, 1+strings.Count(string(src[:at[0]]), "\n"))
		}
	}
}

// counted reads a counter as /metrics would report it.
func counted(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			matched := 0
			for _, label := range metric.GetLabel() {
				if labels[label.GetName()] == label.GetValue() {
					matched++
				}
			}
			if matched == len(labels) {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}
