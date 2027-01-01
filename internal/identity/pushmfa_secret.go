// An approval has to prove the device.
//
// The person's access token alone raises a push challenge, reads the number to
// match and reaches the verify route. Each push registration therefore gets a
// random secret, returned once to a device that says it will keep it and
// stored here only as its SHA-256. An approval that presents it is device-proven; anything
// that lets a signed-in session strengthen itself takes only such an approval.
// A registration without a secret (an older app) may still answer a sign-in,
// recorded as not device-proven.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// ErrPushDeviceSecret refuses an approval that does not prove the device.
var ErrPushDeviceSecret = errors.New("this approval does not prove the device")

// pushDeviceSecretCode goes with that refusal: the app drops the secret it
// holds and registers again.
const pushDeviceSecretCode = "push_device_secret_invalid"

// newPushDeviceSecret returns a 256-bit secret and the hash that is stored.
func newPushDeviceSecret() (secret, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("failed to generate device secret: %w", err)
	}
	secret = base64.RawURLEncoding.EncodeToString(raw)
	return secret, hashPushDeviceSecret(secret), nil
}

func hashPushDeviceSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// pushDeviceBySecret returns the user's device the secret belongs to, or "".
// The challenge is published to all of the user's phones, so any of them may
// answer it, not only the one it was addressed to.
func (s *Service) pushDeviceBySecret(ctx context.Context, userID, secret string) (string, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", err
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id::text, secret_hash FROM mfa_push_devices
		 WHERE user_id = $1 AND org_id = $2 AND secret_hash IS NOT NULL`, userID, org.ID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	want, found := []byte(hashPushDeviceSecret(secret)), ""
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return "", err
		}
		if subtle.ConstantTimeCompare(want, []byte(hash)) == 1 {
			found = id
		}
	}
	return found, rows.Err()
}

// pushDeviceHasSecret reports whether the registration must present a secret.
// A registration that is gone has none; approvingDeviceUsable refuses it.
func (s *Service) pushDeviceHasSecret(ctx context.Context, deviceID string) (bool, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	var has bool
	err = s.db.Pool.QueryRow(ctx,
		`SELECT secret_hash IS NOT NULL FROM mfa_push_devices WHERE id = $1 AND org_id = $2`,
		deviceID, org.ID).Scan(&has)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return has, err
}

// HasProvenPushDevice reports whether the user has an enabled push device that
// can give a device-proven approval. Push is offered for a step-up only then.
func (s *Service) HasProvenPushDevice(ctx context.Context, userID string) (bool, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	var has bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM mfa_push_devices
		                WHERE user_id = $1 AND org_id = $2 AND enabled AND secret_hash IS NOT NULL)`,
		userID, org.ID).Scan(&has)
	return has, err
}
