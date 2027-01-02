package config

import (
	"strings"
	"testing"
)

// The services seal their secrets with AES-256, whose key is exactly 32 bytes.
// Any other length leaves them storing secrets unencrypted with only a warning,
// so production must not start on one.
func TestProductionRefusesAnEncryptionKeyOfTheWrongLength(t *testing.T) {
	t.Setenv("ENCRYPTION_KEYS", "")
	for _, tc := range []struct {
		name    string
		key     string
		refused bool
	}{
		{"31 bytes", strings.Repeat("k", 31), true},
		{"32 bytes", strings.Repeat("k", 32), false},
		{"33 bytes", strings.Repeat("k", 33), true},
		{"32 characters that are 33 bytes", strings.Repeat("k", 31) + "é", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{Environment: "production", EncryptionKey: tc.key}
			err := c.ValidateProduction()
			if err == nil {
				t.Fatal("this config misses other required settings and passed")
			}
			if got := strings.Contains(err.Error(), "encryption_key must be exactly 32 bytes"); got != tc.refused {
				t.Errorf("refused for its length = %v, want %v: %v", got, tc.refused, err)
			}
			if strings.Contains(err.Error(), "kkkk") {
				t.Error("the refusal quotes the key")
			}
		})
	}
}
