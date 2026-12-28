package identity

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// StartStoredSecretUpkeep starts the hourly, leader-gated job that seals the
// authenticator secrets stored before they were sealed, and removes spent
// sign-in links and QR sessions.
//
// The first run is an hour after the start, not at it. During a rolling update
// the previous version still answers sign-ins, and it cannot read a sealed
// secret.
func (s *Service) StartStoredSecretUpkeep(ctx context.Context) {
	var rdb *redis.Client
	if s.redis != nil {
		rdb = s.redis.Client
	}
	leader.RunPeriodic(orgctx.WithBypassRLS(ctx), rdb, s.logger, "identity:stored-secret-upkeep", time.Hour, func(ctx context.Context) {
		if n, err := s.sealTOTPSecrets(ctx); err != nil {
			s.logger.Error("authenticator secrets could not be sealed; the next run tries again", zap.Error(err))
		} else if n > 0 {
			s.logger.Info("authenticator secrets sealed", zap.Int("count", n))
		}
		// It logs what failed.
		_ = s.CleanupExpiredPasswordlessSessions(ctx)
	})
}

// sealTOTPSecrets seals every secret that is not, and returns how many it did.
// Without a usable ENCRYPTION_KEY it does nothing.
func (s *Service) sealTOTPSecrets(ctx context.Context) (int, error) {
	if probe, err := s.idpCipher.Encrypt("probe"); err != nil || probe == "probe" {
		return 0, err
	}
	ctx = orgctx.WithBypassRLS(ctx)
	type row struct{ id, secret string }
	sealed := 0
	for {
		//orgscope:ignore the job covers every organization; the update is by primary key
		rows, err := s.db.Pool.Query(ctx, `
			SELECT id::text, secret FROM mfa_totp
			WHERE secret <> '' AND secret NOT LIKE 'encv%' LIMIT 500`)
		if err != nil {
			return sealed, err
		}
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.secret); err != nil {
				rows.Close()
				return sealed, err
			}
			batch = append(batch, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sealed, err
		}
		if len(batch) == 0 {
			return sealed, nil
		}
		for _, r := range batch {
			enc, err := s.idpCipher.Encrypt(r.secret)
			if err != nil {
				return sealed, err
			}
			// A person who enrolled again meanwhile has another row.
			//orgscope:ignore the row was read above by the same job
			if _, err := s.db.Pool.Exec(ctx, `UPDATE mfa_totp SET secret = $2 WHERE id = $1 AND secret = $3`, r.id, enc, r.secret); err != nil {
				return sealed, err
			}
			sealed++
		}
	}
}
