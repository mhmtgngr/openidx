package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/config"
)

// The acr claim and the mint-time gate read the session the server recorded,
// with the same step-up window the freshness gate uses.
func TestSessionACRReadsTheRecordedSession(t *testing.T) {
	svc, ctx, cleanup := stampFixture(t)
	defer cleanup()
	svc.config = &config.Config{StepUpMaxAge: 15 * time.Minute}

	pwd, fresh, stale, key := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, id := range []string{pwd, fresh, stale, key} {
		seedStampSession(t, svc, ctx, id)
	}
	svc.recordSessionAuthMethods(ctx, pwd, []string{"pwd"})
	svc.recordSessionAuthMethods(ctx, fresh, mfaAuthMethods("pwd", "totp"))
	svc.recordSessionAuthMethods(ctx, stale, mfaAuthMethods("pwd", "totp"))
	if _, err := svc.db.Pool.Exec(ctx, `UPDATE sessions SET mfa_verified_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, stale); err != nil {
		t.Fatal(err)
	}
	svc.recordSessionAuthMethods(ctx, key, mfaAuthMethods("pwd", "webauthn"))

	for id, want := range map[string]string{
		pwd: ACRPassword, fresh: ACRMFAFresh, stale: ACRMFA, key: ACRPhishingResistant, uuid.NewString(): "",
	} {
		if got := svc.sessionACR(ctx, id); got != want {
			t.Errorf("session %s: acr = %q, want %q", id, got, want)
		}
	}
}

// A request that asks for more than the session proved is not minted; with no
// factor that could satisfy it, the answer says so.
func TestACRGateRefusesWhatTheSessionCannotProve(t *testing.T) {
	svc, ctx, cleanup := stampFixture(t)
	defer cleanup()
	svc.config = &config.Config{StepUpMaxAge: 15 * time.Minute}
	id := uuid.NewString()
	seedStampSession(t, svc, ctx, id)
	svc.recordSessionAuthMethods(ctx, id, []string{"pwd"})
	acrApplications(t, svc, ctx)

	gin.SetMode(gin.TestMode)
	run := func(acr string) (*httptest.ResponseRecorder, bool) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/login", nil).WithContext(ctx)
		ok := svc.acrGateAllows(c, map[string]string{"client_id": "c", "session_id": id, paramACRValues: acr}, uuid.NewString(), false)
		return w, ok
	}
	if _, ok := run(""); !ok {
		t.Fatal("no acr_values must mint")
	}
	if _, ok := run(ACRPassword); !ok {
		t.Fatal("a password session satisfies urn:openidx:pwd")
	}
	w, ok := run(ACRMFA)
	if ok || w.Code != http.StatusForbidden {
		t.Fatalf("urn:openidx:mfa on a password session: ok=%v code=%d", ok, w.Code)
	}
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != errUnmetAuthnRequired {
		t.Fatalf("error = %v", body["error"])
	}
}

// acrApplications creates the tables an application's own demand is read from,
// with one application, client "strict", that requires a fresh factor.
func acrApplications(t *testing.T, svc *Service, ctx context.Context) {
	t.Helper()
	if _, err := svc.db.Pool.Exec(ctx, `
		DROP TABLE IF EXISTS resource_conditions, applications;
		CREATE TABLE applications (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), name TEXT, kind TEXT, client_id TEXT, org_id UUID, enabled BOOLEAN DEFAULT true);
		CREATE TABLE resource_conditions (application_id UUID PRIMARY KEY, require_device_trust BOOLEAN DEFAULT false,
			max_risk_score INT, allowed_countries TEXT[] DEFAULT '{}', require_step_up BOOLEAN DEFAULT false, legacy_roles TEXT[] DEFAULT '{}');
		INSERT INTO applications (name, kind, client_id, org_id) VALUES ('Strict', 'oidc', 'strict', '`+stampOrg+`');
		INSERT INTO resource_conditions (application_id, require_step_up) SELECT id, true FROM applications`); err != nil {
		t.Fatalf("schema: %v", err)
	}
}

// An application that requires a fresh factor adds that to what the client asked
// for. It used to replace it, so a request for a passkey was met by a code from
// an app; and when the application could not be read, its demand was dropped.
func TestAnApplicationsStepUpAddsToTheClientsRequest(t *testing.T) {
	svc, ctx, cleanup := stampFixture(t)
	defer cleanup()
	svc.config = &config.Config{StepUpMaxAge: 15 * time.Minute}
	acrApplications(t, svc, ctx)
	session := func(method string, stale bool) string {
		id := uuid.NewString()
		seedStampSession(t, svc, ctx, id)
		svc.recordSessionAuthMethods(ctx, id, mfaAuthMethods("pwd", method))
		if stale {
			if _, err := svc.db.Pool.Exec(ctx, `UPDATE sessions SET mfa_verified_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	code, key, oldKey := session("totp", false), session("webauthn", false), session("webauthn", true)

	gin.SetMode(gin.TestMode)
	gate := func(client, id, acr string) (bool, int) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/login", nil).WithContext(ctx)
		return svc.acrGateAllows(c, map[string]string{"client_id": client, "session_id": id, paramACRValues: acr}, uuid.NewString(), false), w.Code
	}
	for _, tc := range []struct {
		name, client, session, acr string
		want                       bool
	}{
		{"a fresh code, nothing asked", "strict", code, "", true},
		{"a fresh code, a passkey asked", "strict", code, ACRPhishingResistant, false},
		{"a fresh passkey, a passkey asked", "strict", key, ACRPhishingResistant, true},
		{"an old passkey, a passkey asked", "strict", oldKey, ACRPhishingResistant, false},
		{"an old passkey, no demand of the application", "other", oldKey, ACRPhishingResistant, true},
	} {
		if got, _ := gate(tc.client, tc.session, tc.acr); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.want)
		}
	}

	if _, err := svc.db.Pool.Exec(ctx, `DROP TABLE resource_conditions`); err != nil {
		t.Fatal(err)
	}
	if ok, status := gate("strict", oldKey, ""); ok || status < 500 {
		t.Errorf("the application's demand cannot be read: allowed = %v, status %d", ok, status)
	}
}
