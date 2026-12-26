package oauth

import (
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/openidx/openidx/internal/common/jwksverify"
)

// Every token this service issues verifies with the same keys, so a signature
// does not say what a token is for; its header does. Both helpers take a token
// that has already been verified.

func tokenHeader(token string) map[string]interface{} {
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return nil
	}
	return parsed.Header
}

func isAccessToken(token string, claims jwt.MapClaims) bool {
	return jwksverify.IsAccessToken(tokenHeader(token), claims)
}

// isSignInToken reports whether token is one a sign-in hands out: an ID token,
// which has no type of its own, or an access token.
func isSignInToken(token string, claims jwt.MapClaims) bool {
	header := tokenHeader(token)
	typ, _ := header["typ"].(string)
	return header != nil && (typ == "" || strings.EqualFold(typ, "JWT") || jwksverify.IsAccessToken(header, claims))
}
