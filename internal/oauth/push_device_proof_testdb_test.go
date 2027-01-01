package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/pushenroll"
	"github.com/openidx/openidx/internal/identity"
)

// An access token alone raises a push prompt, reads its number and answers it.
// Only an approval that presents the registered device's secret lets a session
// strengthen itself.
func TestABearerAloneCannotRaiseAndApproveItsOwnStepUp(t *testing.T) {
	f := newMFAGraceFixture(t)
	f.s.config.PushMFA.Enabled = true
	f.s.config.PushMFA.ChallengeTimeout = 120
	f.s.config.PushMFA.AutoApprove = true
	ids := identity.NewService(f.db, f.s.redis, f.s.config, zap.NewNop())
	f.s.identityService = ids
	ctx := f.orgCtx

	registerAs := func(u *identity.User, token string, supported bool) *identity.PushMFADevice {
		t.Helper()
		d, err := ids.RegisterPushMFADevice(ctx, u.ID, &identity.PushMFAEnrollment{
			DeviceToken: token, Platform: "android", DeviceSecretSupported: supported,
		}, "203.0.113.7")
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		return d
	}
	register := func(u *identity.User, token string) string {
		t.Helper()
		return registerAs(u, token, true).DeviceSecret
	}
	// answer raises a prompt and approves it as the bearer would, returning
	// the challenge id.
	answer := func(u *identity.User, secret string) (string, error) {
		t.Helper()
		ch, err := ids.CreatePushMFAChallenge(ctx, &identity.PushMFAChallengeRequest{UserID: u.ID})
		if err != nil {
			t.Fatalf("challenge: %v", err)
		}
		_, err = ids.VerifyPushMFAChallenge(ctx, u.ID, &identity.PushMFAChallengeResponse{
			ChallengeID: ch.ID, ChallengeCode: ch.ChallengeCode, Approved: true, DeviceSecret: secret,
		})
		return ch.ID, err
	}
	stepUp := func(u *identity.User, challengeID string) bool {
		t.Helper()
		ok, err := f.s.verifyStepUpFactor(ctx, u.ID, "push", challengeID, "203.0.113.7", "test")
		if err != nil {
			t.Fatalf("step-up: %v", err)
		}
		return ok
	}
	// finish completes a sign-in's MFA step with an approved challenge.
	finish := func(u *identity.User, challengeID string, extra map[string]string) string {
		t.Helper()
		data := map[string]string{"user_id": u.ID}
		for k, v := range extra {
			data[k] = v
		}
		putMFASession(t, f.s, "proof-"+challengeID, data)
		body, _ := json.Marshal(map[string]string{"mfa_session": "proof-" + challengeID, "method": "push", "code": challengeID})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/mfa-verify", strings.NewReader(string(body))).WithContext(ctx)
		c.Request.Header.Set("Content-Type", "application/json")
		f.s.handleMFAVerify(c)
		return w.Body.String()
	}
	const refusal = "approval from an updated authenticator app"

	t.Run("registered device: the secret is required and its hash alone is stored", func(t *testing.T) {
		u := f.user("proven")
		secret := register(u, "ntfy:proven-"+f.suffix)
		if len(secret) < 43 {
			t.Fatalf("registration issued secret %q", secret)
		}
		var stored string
		if err := f.db.Pool.QueryRow(ctx, `SELECT secret_hash FROM mfa_push_devices WHERE user_id = $1 AND org_id = $2`,
			u.ID, f.org).Scan(&stored); err != nil || stored == secret || len(stored) != 64 {
			t.Fatalf("stored %q (err %v), want the SHA-256 of the secret", stored, err)
		}
		for name, wrong := range map[string]string{"no secret": "", "wrong secret": "not-the-secret"} {
			id, err := answer(u, wrong)
			if !errors.Is(err, identity.ErrPushDeviceSecret) {
				t.Fatalf("%s: err = %v, want ErrPushDeviceSecret", name, err)
			}
			if stepUp(u, id) {
				t.Fatalf("%s: the step-up passed", name)
			}
		}
		id, err := answer(u, secret)
		if err != nil || !stepUp(u, id) {
			t.Fatalf("the device's own approval did not step up: %v", err)
		}
		devices, err := ids.GetPushMFADevices(ctx, u.ID)
		if err != nil || len(devices) != 1 || devices[0].DeviceSecret != "" {
			t.Fatalf("a read returned the secret: %+v %v", devices, err)
		}
	})

	t.Run("device registered earlier: signs in, raises nothing", func(t *testing.T) {
		u := f.user("legacy")
		register(u, "ntfy:legacy-"+f.suffix)
		f.exec(`UPDATE mfa_push_devices SET secret_hash = NULL WHERE user_id = $1`, u.ID)
		if f.s.hasProvenPush(ctx, u.ID) {
			t.Fatal("push would be offered for a step-up")
		}
		id, err := answer(u, "")
		if err != nil {
			t.Fatalf("a device without a secret can no longer answer a sign-in: %v", err)
		}
		if stepUp(u, id) {
			t.Fatal("an unproven approval raised the session")
		}
		if got := finish(u, id, map[string]string{paramRequireDeviceProof: "1"}); !strings.Contains(got, refusal) {
			t.Fatalf("an unproven approval completed a sign-in that rests on a token: %s", got)
		}
		if got := finish(u, id, nil); strings.Contains(got, refusal) {
			t.Fatalf("a password sign-in was refused: %s", got)
		}
	})

	t.Run("an app that keeps no secret is issued none and still signs in", func(t *testing.T) {
		u := f.user("old-app")
		d := registerAs(u, "ntfy:old-app-"+f.suffix, false)
		if d.DeviceSecret != "" || d.HasDeviceSecret || f.s.hasProvenPush(ctx, u.ID) {
			t.Fatalf("an app that did not ask was given a secret: %+v", d)
		}
		id, err := answer(u, "")
		if err != nil {
			t.Fatalf("the phone cannot answer a sign-in: %v", err)
		}
		if got := finish(u, id, nil); strings.Contains(got, refusal) {
			t.Fatalf("a password sign-in was refused: %s", got)
		}
		if stepUp(u, id) {
			t.Fatal("an unproven approval raised the session")
		}
	})

	t.Run("registering again without the capability keeps the secret", func(t *testing.T) {
		u := f.user("downgrade")
		token := "ntfy:downgrade-" + f.suffix
		secret := register(u, token)
		again := registerAs(u, token, false)
		if again.DeviceSecret != "" || !again.HasDeviceSecret {
			t.Fatalf("re-registration: %+v, want the stored secret kept and none returned", again)
		}
		if _, err := answer(u, ""); !errors.Is(err, identity.ErrPushDeviceSecret) {
			t.Fatalf("the proven device became unproven: err = %v", err)
		}
		if id, err := answer(u, secret); err != nil || !stepUp(u, id) {
			t.Fatalf("the secret stopped working: %v", err)
		}
		// A second install that keeps none does not remove the proven row,
		// though that one has approved nothing.
		f.exec(`UPDATE mfa_push_devices SET last_used_at = NULL WHERE user_id = $1`, u.ID)
		registerAs(u, "ntfy:downgrade-old-"+f.suffix, false)
		if !f.s.hasProvenPush(ctx, u.ID) {
			t.Fatal("an older app's registration removed the proven device")
		}
		// An install that keeps one replaces a row that never approved.
		registerAs(u, "ntfy:downgrade-new-"+f.suffix, true)
		devices, err := ids.GetPushMFADevices(ctx, u.ID)
		if err != nil || len(devices) != 1 {
			t.Fatalf("devices after a new install: %d %v", len(devices), err)
		}
	})

	t.Run("any of the user's phones may answer with its own secret", func(t *testing.T) {
		u := f.user("two-phones")
		first := register(u, "ntfy:first-"+f.suffix)
		f.exec(`UPDATE mfa_push_devices SET last_used_at = NOW() WHERE user_id = $1`, u.ID)
		register(u, "ntfy:second-"+f.suffix)
		if id, err := answer(u, first); err != nil || !stepUp(u, id) {
			t.Fatalf("the other phone's approval did not count: %v", err)
		}
		other := f.user("someone-else")
		theirs := register(other, "ntfy:theirs-"+f.suffix)
		if _, err := answer(u, theirs); !errors.Is(err, identity.ErrPushDeviceSecret) {
			t.Fatalf("another user's secret: err = %v", err)
		}
		// Naming another user's device token gets no secret for it.
		if got := register(other, "ntfy:first-"+f.suffix); got != "" {
			t.Fatal("registering another user's token issued a secret")
		}
		if id, err := answer(u, first); err != nil || !stepUp(u, id) {
			t.Fatalf("the owner's secret was replaced: %v", err)
		}
	})

	t.Run("a ticket minted for a bearer neither issues nor replaces a secret", func(t *testing.T) {
		u := f.user("agent")
		redeem := func(token string) (string, error) {
			t.Helper()
			ticket, err := pushenroll.Mint(ctx, f.s.redis.Client,
				pushenroll.TicketData{UserID: u.ID, OrgID: f.org, EnrollmentSessionID: "33333333-0000-0000-0000-000000000001"}, 0)
			if err != nil {
				t.Fatal(err)
			}
			d, err := ids.CompletePushEnrollment(ctx, ticket,
				&identity.PushMFAEnrollment{DeviceToken: token, Platform: "android", DeviceSecretSupported: true}, "203.0.113.7")
			if err != nil {
				return "", err
			}
			return d.DeviceSecret, nil
		}
		first, err := redeem("ntfy:agent-" + f.suffix)
		if err != nil || first == "" {
			t.Fatalf("the account's first factor got no secret: %q %v", first, err)
		}
		again, err := redeem("ntfy:agent-" + f.suffix)
		if err != nil || again != "" {
			t.Fatalf("re-registering on a bearer's ticket returned secret %q, err %v", again, err)
		}
		if id, err := answer(u, first); err != nil || !stepUp(u, id) {
			t.Fatalf("the phone's secret stopped working: %v", err)
		}
	})

	t.Run("a step-up of a signed-in session asks for a proven approval", func(t *testing.T) {
		u := f.user("acr")
		register(u, "ntfy:acr-"+f.suffix)
		if got := f.s.acrChallengeMethods(ctx, u.ID, []string{ACRMFA}); len(got) != 1 || got[0] != "push" {
			t.Fatalf("methods with a proven device = %v", got)
		}
		f.exec(`UPDATE mfa_push_devices SET secret_hash = NULL WHERE user_id = $1`, u.ID)
		if got := f.s.acrChallengeMethods(ctx, u.ID, []string{ACRMFA}); len(got) != 0 {
			t.Fatalf("methods without a proven device = %v", got)
		}
	})

	t.Run("passwordless phone sign-in takes a proven device only", func(t *testing.T) {
		u := f.user("phone-only")
		register(u, "ntfy:phone-only-"+f.suffix)
		start := func() (int, map[string]string) {
			t.Helper()
			if err := f.s.redis.Client.Set(ctx, "login_session:pl", `{"client_id":"c"}`, 0).Err(); err != nil {
				t.Fatal(err)
			}
			w := postJSON(t, func(c *gin.Context) {
				c.Request = c.Request.WithContext(ctx)
				f.s.handlePasswordlessPhoneInit(c)
			}, map[string]string{"username": u.UserName, "login_session": "pl"})
			var body struct {
				MFASession string `json:"mfa_session"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			data := map[string]string{}
			if body.MFASession != "" {
				raw, err := f.s.redis.Client.Get(ctx, "mfa_session:"+body.MFASession).Result()
				if err != nil {
					t.Fatal(err)
				}
				_ = json.Unmarshal([]byte(raw), &data)
			}
			return w.Code, data
		}
		if code, data := start(); code != http.StatusOK || data[paramRequireDeviceProof] == "" {
			t.Fatalf("with a proven device: %d %v", code, data)
		}
		f.exec(`UPDATE mfa_push_devices SET secret_hash = NULL WHERE user_id = $1`, u.ID)
		if code, _ := start(); code != http.StatusBadRequest {
			t.Fatalf("without a proven device: %d", code)
		}
	})
}
