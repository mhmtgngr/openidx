package identity

import (
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/secretcrypt"
)

// A secret stored before secrets were sealed keeps working, is sealed by the
// job, and works afterwards. Without a key nothing is touched.
func TestStoredTOTPSecretsAreSealed(t *testing.T) {
	s, db, ctx, secret := newTOTPService(t)
	stored := func() (v string) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, `SELECT secret FROM mfa_totp WHERE user_id = $1`, totpUser).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	keyed := s.idpCipher
	s.idpCipher = secretcrypt.NewNoop()
	if n, err := s.sealTOTPSecrets(ctx); err != nil || n != 0 || stored() != secret {
		t.Fatalf("without a key: sealed %d, %v", n, err)
	}
	s.idpCipher = keyed
	if n, err := s.sealTOTPSecrets(ctx); err != nil || n != 1 {
		t.Fatalf("sealed %d, %v; want 1", n, err)
	}
	if got := stored(); !secretcrypt.IsEncrypted(got) || strings.Contains(got, secret) {
		t.Fatalf("the secret is still readable in the table")
	}
	if n, err := s.sealTOTPSecrets(ctx); err != nil || n != 0 {
		t.Fatalf("the second run sealed %d, %v; want 0", n, err)
	}
	if ok, err := s.VerifyTOTP(ctx, totpUser, "000000"); ok || err != nil {
		t.Fatalf("a wrong code: %v, %v", ok, err)
	}
	if ok, err := s.VerifyTOTP(ctx, totpUser, currentTOTP(t, secret)); !ok || err != nil {
		t.Fatalf("the right code against a sealed secret: %v, %v", ok, err)
	}
}

func TestOTPCodeHashIsKeyedAndBoundToItsChallenge(t *testing.T) {
	s := &Service{}
	a := s.hashOTPCode("one", "123456")
	if a == s.hashOTPCode("two", "123456") || a == s.hashOTPCode("one", "123457") {
		t.Error("the hash does not depend on both the challenge and the code")
	}
	if a != s.hashOTPCode("one", "123456") {
		t.Error("the hash is not stable")
	}
}
