package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// A client secret is only ever compared, so a digest of it is stored. The
// secrets are 32 random bytes made here, which is what makes a plain SHA-256
// enough.
const hashedSecretTag = "sha256:"

// storedClientSecret is what the table holds for secret.
func storedClientSecret(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hashedSecretTag + hex.EncodeToString(sum[:])
}

// secretMatches compares the presented secret with the stored one, which is a
// digest, or the secret itself in a row the job below has not reached.
func (c *OAuthClient) secretMatches(presented string) bool {
	if strings.HasPrefix(c.ClientSecret, hashedSecretTag) {
		presented = storedClientSecret(presented)
	}
	return subtle.ConstantTimeCompare([]byte(c.ClientSecret), []byte(presented)) == 1
}

// StartClientSecretUpkeep starts the hourly, leader-gated job that replaces
// client secrets stored as they are by their digests. The first run is an hour
// after the start: during a rolling update the previous version still
// authenticates clients, and it knows no digests.
func (s *Service) StartClientSecretUpkeep(ctx context.Context) {
	var rdb *redis.Client
	if s.redis != nil {
		rdb = s.redis.Client
	}
	leader.RunPeriodic(ctx, rdb, s.logger, "oauth:client-secret-upkeep", time.Hour, func(ctx context.Context) {
		if n, err := s.hashClientSecrets(ctx); err != nil {
			s.logger.Error("client secrets could not be hashed; the next run tries again", zap.Error(err))
		} else if n > 0 {
			s.logger.Info("client secrets hashed", zap.Int64("count", n))
		}
	})
}

func (s *Service) hashClientSecrets(ctx context.Context) (int64, error) {
	//orgscope:ignore the job covers every organization
	tag, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), `
		UPDATE oauth_clients
		SET client_secret = 'sha256:' || encode(sha256(convert_to(client_secret, 'UTF8')), 'hex')
		WHERE client_secret <> '' AND client_secret NOT LIKE 'sha256:%'`)
	return tag.RowsAffected(), err
}
