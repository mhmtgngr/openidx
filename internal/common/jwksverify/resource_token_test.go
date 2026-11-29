package jwksverify

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A resource token (RFC 8707) is held to its resource: its aud must name the
// resource, and it needs no API access, which a bound token never carries.
// Everything else VerifyBearerToken checks still holds. And a bound token is
// refused by VerifyBearerToken, which is what keeps it out of OpenIDX's APIs.
func TestVerifyResourceToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	const kid = "resource-token-kid"
	const resource = "https://idp.example.test/api/v1/access/mcp"
	srv := newJWKSServer(t, kid, &key.PublicKey)
	defer srv.Close()
	sign := func(typ string, claims jwt.MapClaims) string {
		t.Helper()
		if _, set := claims["exp"]; !set {
			claims["exp"] = float64(time.Now().Add(time.Hour).Unix())
		}
		if _, set := claims[OrgIDClaim]; !set {
			claims[OrgIDClaim] = testOrgID
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		tok.Header["typ"] = typ
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return s
	}
	bound := func() jwt.MapClaims { return jwt.MapClaims{"sub": "u", "client_id": "c", "aud": resource} }

	for name, tok := range map[string]string{
		"a bound access token": sign(AccessTokenType, bound()),
		"an audience list":     sign(AccessTokenType, jwt.MapClaims{"sub": "u", "client_id": "c", "aud": []interface{}{"other", resource}}),
	} {
		resetJWKSCache()
		if _, err := VerifyResourceToken(srv.URL, tok, resource); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
	for name, tok := range map[string]string{
		"a token for the client":   sign(AccessTokenType, jwt.MapClaims{"sub": "u", "client_id": "c", "aud": "c"}),
		"a token with no audience": sign(AccessTokenType, jwt.MapClaims{"sub": "u", "client_id": "c"}),
		"a token for a sub-path":   sign(AccessTokenType, jwt.MapClaims{"sub": "u", "client_id": "c", "aud": resource + "/x"}),
	} {
		resetJWKSCache()
		if _, err := VerifyResourceToken(srv.URL, tok, resource); !errors.Is(err, ErrWrongAudience) {
			t.Errorf("%s: err = %v, want ErrWrongAudience", name, err)
		}
	}
	resetJWKSCache()
	expired := bound()
	expired["exp"] = float64(time.Now().Add(-time.Minute).Unix())
	if _, err := VerifyResourceToken(srv.URL, sign(AccessTokenType, expired), resource); err == nil {
		t.Error("an expired token was accepted")
	}
	resetJWKSCache()
	if _, err := VerifyResourceToken(srv.URL, sign("JWT", jwt.MapClaims{"sub": "u", "aud": resource}), resource); !errors.Is(err, ErrNotAccessToken) {
		t.Errorf("an ID token for the resource: err = %v, want ErrNotAccessToken", err)
	}
	resetJWKSCache()
	noOrg := bound()
	noOrg[OrgIDClaim] = ""
	if _, err := VerifyResourceToken(srv.URL, sign(AccessTokenType, noOrg), resource); !errors.Is(err, ErrNoOrganization) {
		t.Errorf("a token naming no organization: err = %v, want ErrNoOrganization", err)
	}
	resetJWKSCache()
	if _, err := VerifyResourceToken(srv.URL, sign(AccessTokenType, bound()), ""); !errors.Is(err, ErrWrongAudience) {
		t.Errorf("no resource to hold it to: err = %v, want ErrWrongAudience", err)
	}
	resetJWKSCache()
	if _, err := VerifyBearerToken(srv.URL, sign(AccessTokenType, bound())); !errors.Is(err, ErrNoAPIAccess) {
		t.Errorf("a bound token at the APIs: err = %v, want ErrNoAPIAccess", err)
	}
}
