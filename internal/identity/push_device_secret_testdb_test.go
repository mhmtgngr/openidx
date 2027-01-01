package identity

import (
	"net/http"
	"testing"

	"github.com/openidx/openidx/internal/common/middleware"
)

// The secret goes only to a client that says it keeps one, and a wrong or
// missing one is refused with a code the app acts on.
func TestPushDeviceSecretOverHTTP(t *testing.T) {
	h := newSelfServiceHarness(t)
	h.svc.cfg.PushMFA.ChallengeTimeout = 120
	register := func(user, token string, extra map[string]interface{}) (int, map[string]interface{}) {
		t.Helper()
		body := map[string]interface{}{"device_token": token, "platform": "android", "device_name": "Pixel"}
		for k, v := range extra {
			body[k] = v
		}
		return h.do(http.MethodPost, "/api/v1/identity/mfa/push/register", h.bearer(user), body)
	}

	old := h.seedUser("push-old-app")
	status, out := register(old, "ntfy:old-"+randomTag(), nil)
	if status != http.StatusCreated || out["device_secret"] != nil || out["has_device_secret"] != false {
		t.Fatalf("a registration that keeps no secret: %d %v", status, out)
	}

	user := h.seedUser("push-new-app")
	status, out = register(user, "ntfy:new-"+randomTag(), map[string]interface{}{"device_secret_supported": true})
	secret, _ := out["device_secret"].(string)
	if status != http.StatusCreated || secret == "" || out["has_device_secret"] != true {
		t.Fatalf("a registration that keeps the secret: %d %v", status, out)
	}

	bearer := h.bearer(user)
	status, ch := h.do(http.MethodPost, "/api/v1/identity/mfa/push/challenge", bearer, map[string]interface{}{})
	if status != http.StatusCreated {
		t.Fatalf("challenge: %d %v", status, ch)
	}
	verify := func(deviceSecret string) (int, map[string]interface{}) {
		t.Helper()
		return h.do(http.MethodPost, "/api/v1/identity/mfa/push/verify", bearer, map[string]interface{}{
			"challenge_id": ch["challenge_id"], "challenge_code": ch["challenge_code"],
			"approved": true, "device_secret": deviceSecret,
		})
	}
	for _, wrong := range []string{"", "not-the-secret"} {
		if status, out := verify(wrong); status != http.StatusForbidden || out["code"] != pushDeviceSecretCode {
			t.Fatalf("secret %q: %d %v, want 403 with code %s", wrong, status, out, pushDeviceSecretCode)
		}
	}
	if status, out := verify(secret); status != http.StatusOK {
		t.Fatalf("the device's own secret: %d %v", status, out)
	}
}

// The recovery the operator guide gives for an account with no password whose
// only factor is a phone registered before secrets existed: it can neither
// register again nor remove the phone itself, another administrator's reset
// lets it register, and it cannot reset itself.
func TestAResetLetsAPasswordlessAccountRegisterItsPhoneAgain(t *testing.T) {
	h := newSelfServiceHarness(t)
	user := h.seedUser("passwordless-push")
	h.exec(`UPDATE users SET password_hash = NULL WHERE id = $1::uuid`, user)
	token := "ntfy:legacy-" + randomTag()
	device := h.scalar(`INSERT INTO mfa_push_devices (user_id, device_token, platform, device_name, enabled, org_id)
		VALUES ($1::uuid, $2, 'android', 'Pixel', true, $3::uuid) RETURNING id::text`,
		user, token, middleware.DefaultOrgID)
	own := h.bearerWithRoles(user, "admin")
	body := map[string]interface{}{"device_token": token, "platform": "android", "device_secret_supported": true}

	for _, attempt := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/identity/mfa/push/register"},
		{http.MethodDelete, "/api/v1/identity/mfa/push/devices/" + device},
	} {
		status, out := h.do(attempt.method, attempt.path, own, body)
		if status != http.StatusForbidden || out["error"] != reauthUnavailable {
			t.Fatalf("%s %s: %d %v, want 403 %s", attempt.method, attempt.path, status, out, reauthUnavailable)
		}
	}
	reset := "/api/v1/identity/users/" + user + "/mfa/reset"
	if status, out := h.do(http.MethodPost, reset, own, nil); status != http.StatusForbidden {
		t.Fatalf("resetting one's own factors: %d %v, want 403", status, out)
	}
	other := h.seedUser("second-admin")
	if status, out := h.do(http.MethodPost, reset, h.bearerWithRoles(other, "admin"), nil); status != http.StatusOK {
		t.Fatalf("another administrator's reset: %d %v", status, out)
	}
	status, out := h.do(http.MethodPost, "/api/v1/identity/mfa/push/register", own, body)
	if status != http.StatusCreated || out["device_secret"] == nil {
		t.Fatalf("registering after the reset: %d %v, want 201 with a secret", status, out)
	}
}

// The guide's other way out: an account that signs in through an identity
// provider, and may hold a password, sets one with "forgot password".
func TestAPasswordlessAccountCanSetAPasswordAndRegister(t *testing.T) {
	h := newSelfServiceHarness(t)
	user := h.seedUser("forgot-push")
	h.exec(`UPDATE users SET password_hash = NULL WHERE id = $1::uuid`, user)
	h.seedTOTP(user)
	email := h.scalar(`SELECT email FROM users WHERE id = $1::uuid`, user)

	if status, out := h.do(http.MethodPost, "/api/v1/identity/users/forgot-password", "",
		map[string]string{"email": email}); status != http.StatusOK {
		t.Fatalf("forgot password: %d %v", status, out)
	}
	token := h.scalar(`SELECT token FROM password_reset_tokens WHERE user_id = $1::uuid`, user)
	const password = "A-password-set-by-its-owner-42"
	if status, out := h.do(http.MethodPost, "/api/v1/identity/users/reset-password", "",
		map[string]string{"token": token, "password": password}); status != http.StatusOK {
		t.Fatalf("reset password: %d %v", status, out)
	}
	status, out := h.do(http.MethodPost, "/api/v1/identity/mfa/push/register", h.bearer(user), map[string]interface{}{
		"device_token": "ntfy:forgot-" + randomTag(), "platform": "android",
		"device_secret_supported": true, "current_password": password,
	})
	if status != http.StatusCreated || out["device_secret"] == nil {
		t.Fatalf("registering with the new password: %d %v", status, out)
	}
}
