package jwksverify

import "errors"

// ErrWrongAudience is a token that was not minted for the resource it is
// presented to.
var ErrWrongAudience = errors.New("token audience is not this resource")

// VerifyResourceToken validates a bearer presented to a resource that only
// takes tokens minted for it (RFC 8707): everything VerifyBearerToken checks,
// except API access, and that aud names resource exactly. A token bound to a
// resource never carries API access (the OAuth service leaves it out), which
// is what keeps it out of every API that calls VerifyBearerToken or Auth(); so
// a resource that took VerifyBearerToken's tokens would take none of its own,
// and one that took any token would take tokens minted for other clients'
// APIs. The caller compares the token's organization with the request's.
func VerifyResourceToken(jwksURL, tokenString, resource string) (map[string]interface{}, error) {
	if resource == "" {
		return nil, ErrWrongAudience
	}
	claims, err := verifyAccessToken(jwksURL, tokenString)
	if err != nil {
		return nil, err
	}
	switch aud := claims["aud"].(type) {
	case string:
		if aud == resource {
			return claims, nil
		}
	case []interface{}:
		for _, a := range aud {
			if s, _ := a.(string); s == resource {
				return claims, nil
			}
		}
	}
	return nil, ErrWrongAudience
}
