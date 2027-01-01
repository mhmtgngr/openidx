package config

import (
	"strings"
	"testing"
)

// Production does not start on a keyring that is set and cannot be used: the
// services would otherwise write their secrets unencrypted.
func TestProductionRefusesAnUnusableEncryptionKeyring(t *testing.T) {
	const secret = "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
	c := &Config{Environment: "production", EncryptionKey: strings.Repeat("a", 32)}
	issue := func() string {
		err := c.ValidateProduction()
		if err == nil {
			return ""
		}
		return err.Error()
	}

	t.Setenv("ENCRYPTION_KEYS", secret)
	t.Setenv("ENCRYPTION_ACTIVE_KEK_ID", "1")
	got := issue()
	if !strings.Contains(got, "ENCRYPTION_KEYS is set and unusable") {
		t.Errorf("an unusable keyring passed: %q", got)
	}
	if strings.Contains(got, secret[:8]) {
		t.Error("the refusal quotes the key")
	}
	t.Setenv("ENCRYPTION_KEYS", "1:"+secret)
	if got := issue(); strings.Contains(got, "ENCRYPTION_KEYS") {
		t.Errorf("a good keyring is refused: %q", got)
	}
}
