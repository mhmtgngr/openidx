package oauth

import (
	"net/http"

	"github.com/openidx/openidx/internal/metrics"
)

// signInActions names the way of signing in behind each audited action. The
// alert on failed sign-ins and the sign-in dashboard count what is audited, so
// a way of signing in that is audited but missing here goes uncounted.
var signInActions = map[string]string{
	"login":        "password",
	"login_failed": "password",
	// Any first factor can end here, and a password has been counted by then.
	"login_blocked_country": "country",
	"mfa_verified":          "mfa",
	"mfa_failed":            "mfa",
	"step_up_verified":      "mfa",
	"step_up_failed":        "mfa",
	"eam.mfa_satisfied":     "mfa",
	"eam.mfa_failed":        "mfa",
	"passkey_login":         "passkey",
	"magic_link_login":      "magic_link",
	"qr_login":              "qr",
}

// signInMetric is how an audited event counts as a sign-in attempt, if it does.
func signInMetric(category, action, status string) (method, outcome string, ok bool) {
	if status != "success" && status != "failure" {
		return "", "", false
	}
	switch category {
	case "security":
		method, ok = signInActions[action]
	case "sso":
		method, ok = "sso", action == "sso_login" || action == ssoErrNonceMismatch
	case "social_login":
		method, ok = "social", action == "login"
	}
	return method, status, ok
}

// countTokenGrant records what the token endpoint answered. A device that asks
// whether its person has finished yet is refused until they have, which is no
// failure, so for devices only the grants count.
func countTokenGrant(grantType string, status int) {
	operation := "issue"
	switch grantType {
	case "refresh_token":
		operation = "refresh"
	case grantTypeDeviceCode:
		if status != http.StatusOK {
			return
		}
	}
	outcome := "success"
	if status >= http.StatusBadRequest {
		outcome = "failure"
	}
	metrics.RecordTokenOperation(operation, outcome)
}
