package oauth

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/federation/oidcrp"
	"github.com/openidx/openidx/internal/identity"
)

func (f *sessionEndFixture) provider(t *testing.T) string {
	t.Helper()
	var id string
	if err := f.db.Pool.QueryRow(context.Background(), `
		INSERT INTO identity_providers (name, provider_type, issuer_url, client_id, client_secret, scopes, enabled, org_id)
		VALUES ('p-' || gen_random_uuid(), 'oidc', 'https://idp.example.test/' || gen_random_uuid(), 'c', 's', '["openid"]', true, $1::uuid) RETURNING id::text`,
		sessionEndOrg).Scan(&id); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	return id
}

// Everyone whose provider shared no address was signed in to one account: the
// first one created with an empty address.
func TestASocialSignInWithoutAnEmailGetsNobodysAccount(t *testing.T) {
	f := newSessionEndFixture(t)
	p := f.provider(t)
	first, err1 := f.svc.linkOrCreateSocialUser(f.orgCtx, p, &SocialUserInfo{ID: "one-" + f.suffix, Provider: "custom"})
	second, err2 := f.svc.linkOrCreateSocialUser(f.orgCtx, p, &SocialUserInfo{ID: "two-" + f.suffix, Provider: "custom"})
	if err1 == nil || err2 == nil {
		t.Fatalf("signed in without an address: first %q, second %q", first, second)
	}
}

func TestASocialSignInDoesNotVouchForAnUnverifiedEmail(t *testing.T) {
	f := newSessionEndFixture(t)
	p := f.provider(t)
	verified := func(id string) (v bool) {
		if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT email_verified FROM users WHERE id = $1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, claimed := range []bool{false, true} {
		body := `{"sub":"` + f.suffix + `","email":"s` + map[bool]string{true: "1", false: "0"}[claimed] + "-" + f.suffix + `@example.test","email_verified":` + map[bool]string{true: "true", false: "false"}[claimed] + `}`
		info := &SocialUserInfo{Provider: "custom"}
		if err := f.svc.parseGenericUserInfo([]byte(body), info); err != nil {
			t.Fatal(err)
		}
		info.ID += body[len(body)-6:]
		id, err := f.svc.linkOrCreateSocialUser(f.orgCtx, p, info)
		if err != nil {
			t.Fatal(err)
		}
		if got := verified(id); got != claimed {
			t.Errorf("the provider said email_verified=%v and the account says %v", claimed, got)
		}
	}

	// The same address in another spelling is the same person's.
	f.seedUser(t, "ayse")
	_, err := f.svc.linkOrCreateSocialUser(f.orgCtx, p, &SocialUserInfo{ID: "x" + f.suffix, Email: "AYSE-" + f.suffix + "@example.test", Provider: "custom"})
	if !errors.Is(err, ErrSocialAccountConflict) {
		t.Errorf("another spelling of an existing address: %v, want a conflict", err)
	}
}

func TestMicrosoftMailIsNotProof(t *testing.T) {
	for body, want := range map[string]bool{
		`{"id":"1","mail":"ceo@victim.example","userPrincipalName":"x@attacker.example"}`: false,
		`{"id":"1","mail":"A@corp.example","userPrincipalName":"a@corp.example"}`:         true,
		`{"id":"1","userPrincipalName":"a@corp.example"}`:                                 true,
	} {
		info := &SocialUserInfo{}
		if err := (&Service{}).parseMicrosoftUserInfo([]byte(body), info); err != nil || info.EmailVerified != want {
			t.Errorf("%s: verified=%v err=%v, want %v", body, info.EmailVerified, err, want)
		}
	}
}

// A person can set their own address to one nobody here has yet. The owner of
// that address, signing in through the company's provider for the first time,
// was given the account the other person holds the password of.
func TestSSOLinksOnlyToAnAccountThatProvedItsEmail(t *testing.T) {
	f := newSessionEndFixture(t)
	resolve := func(email string, policy identity.JITPolicy, sub string) (*identity.User, string) {
		idp, err := f.ids.GetIdentityProvider(f.orgCtx, f.provider(t))
		if err != nil {
			t.Fatal(err)
		}
		idp.JITPolicy = policy
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/oauth/callback", nil).WithContext(f.orgCtx)
		return f.svc.resolveFederatedUser(f.orgCtx, c, idp,
			&oidcrp.Claims{Sub: sub, Email: email, EmailVerified: true, Raw: map[string]interface{}{}},
			oidcrp.Mapped{ExternalID: sub, Email: email}, sub)
	}
	addr := func(name string) string { return name + "-" + f.suffix + "@example.test" }

	squatter := f.seedUser(t, "squatter")
	for _, policy := range []identity.JITPolicy{{}, {Provision: true}} {
		if u, reason := resolve(addr("squatter"), policy, "s1"); u != nil || reason != ssoErrUserNotFound {
			t.Errorf("policy %+v: linked to an account with an unverified address (user=%v reason=%q)", policy, u, reason)
		}
	}
	if u, _ := resolve(strings.ToUpper(addr("squatter")), identity.JITPolicy{Provision: true}, "s2"); u != nil {
		t.Errorf("a second account was created for another spelling of the address")
	}
	if u, reason := resolve(addr("squatter"), identity.JITPolicy{LinkByEmail: true}, "s3"); u == nil || u.ID != squatter {
		t.Errorf("link_by_email: user=%v reason=%q, want the account", u, reason)
	}

	owner := f.seedUser(t, "owner")
	if _, err := f.db.Pool.Exec(f.orgCtx, `UPDATE users SET email_verified = true WHERE id = $1`, owner); err != nil {
		t.Fatal(err)
	}
	if u, reason := resolve(addr("owner"), identity.JITPolicy{}, "s4"); u == nil || u.ID != owner {
		t.Errorf("verified on both sides: user=%v reason=%q, want the account", u, reason)
	}

	// An administrator's account is never joined by address.
	admin := f.seedUser(t, "boss")
	if _, err := f.db.Pool.Exec(f.orgCtx, `UPDATE users SET email_verified = true WHERE id = $1`, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Pool.Exec(f.orgCtx, `INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT u.id, r.id, u.org_id FROM users u, roles r WHERE u.id = $1 AND r.name = 'admin' AND r.org_id = u.org_id`, admin); err != nil {
		t.Fatal(err)
	}
	if u, reason := resolve(addr("boss"), identity.JITPolicy{LinkByEmail: true}, "s5"); u != nil || reason != ssoErrUserNotFound {
		t.Errorf("an administrator was linked by email (user=%v reason=%q)", u, reason)
	}
	if _, err := f.db.Pool.Exec(f.orgCtx, `UPDATE user_roles SET expires_at = NOW() - interval '1 minute' WHERE user_id = $1`, admin); err != nil {
		t.Fatal(err)
	}
	if u, reason := resolve(addr("boss"), identity.JITPolicy{LinkByEmail: true}, "s5"); u == nil || u.ID != admin {
		t.Errorf("after the role ended: user=%v reason=%q, want the account", u, reason)
	}
}
