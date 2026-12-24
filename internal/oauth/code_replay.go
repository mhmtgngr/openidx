package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// RFC 6749 §4.1.2: "If an authorization code is used more than once, the
// authorization server MUST deny the request and SHOULD revoke (when possible)
// all tokens previously issued based on that authorization code." The code's
// row is deleted when it is used, so what it bought is remembered here.

// codeGrant is what one authorization code bought, and what a caller has to
// hold for a second use of that code to count.
type codeGrant struct {
	ClientID        string `json:"client_id"`
	UserID          string `json:"user_id"`
	Challenge       string `json:"challenge,omitempty"`
	ChallengeMethod string `json:"challenge_method,omitempty"`
	// AccessKey is the token's revocation key, a digest: the record must not
	// be a place to read a working token from.
	AccessKey     string    `json:"access_key"`
	AccessExpires time.Time `json:"access_expires"`
	FamilyID      string    `json:"family_id,omitempty"`
}

func codeGrantKey(code string) string {
	sum := sha256.Sum256([]byte(code))
	return "oauth:code_grant:" + hex.EncodeToString(sum[:])
}

// rememberCodeGrant records what a code bought for as long as the access token
// lives.
func (s *Service) rememberCodeGrant(ctx context.Context, code string, g codeGrant) {
	ttl := time.Until(g.AccessExpires)
	if s.redis == nil || s.redis.Client == nil || ttl <= 0 {
		return
	}
	raw, err := json.Marshal(g)
	if err == nil {
		err = s.redis.Client.Set(ctx, codeGrantKey(code), raw, ttl).Err()
	}
	if err != nil {
		s.logger.Warn("an authorization code's tokens were not recorded; a replay of it revokes nothing", zap.Error(err))
	}
}

// revokeReplayedCode ends the tokens a used code bought when that code is
// presented again by a caller who could have exchanged it: the same client,
// with its secret or the code's PKCE verifier. Anybody else is refused and
// changes nothing, or a code read from a browser's history would sign its
// owner out.
func (s *Service) revokeReplayedCode(ctx context.Context, code, clientID, clientSecret, verifier string) {
	if code == "" || s.redis == nil || s.redis.Client == nil {
		return
	}
	raw, err := s.redis.Client.Get(ctx, codeGrantKey(code)).Bytes()
	if err != nil {
		return
	}
	var g codeGrant
	if json.Unmarshal(raw, &g) != nil || g.ClientID != clientID {
		return
	}
	client, err := s.GetClient(ctx, clientID)
	if err != nil {
		return
	}
	if client.Type == "confidential" && subtle.ConstantTimeCompare([]byte(client.ClientSecret), []byte(clientSecret)) != 1 {
		return
	}
	if g.Challenge != "" && !VerifyPKCE(verifier, g.Challenge, g.ChallengeMethod) {
		return
	}

	if ttl := time.Until(g.AccessExpires); ttl > 0 {
		if err := s.redis.RevocationDB().Set(ctx, g.AccessKey, "1", ttl).Err(); err != nil {
			s.logger.Error("code replay: failed to revoke the access token", zap.Error(err))
		}
	}
	var refresh int64
	if g.FamilyID != "" {
		if refresh, err = s.revokeRefreshTokenFamily(ctx, g.FamilyID); err != nil {
			s.logger.Error("code replay: failed to revoke the refresh token family",
				zap.String("family_id", g.FamilyID), zap.Error(err))
		}
	}
	s.logger.Warn("SECURITY: authorization code used twice; the tokens it bought are revoked",
		zap.String("client_id", logsafe.Clean(clientID)),
		zap.String("user_id", logsafe.Clean(g.UserID)),
		zap.Int64("refresh_tokens_revoked", refresh))
}
