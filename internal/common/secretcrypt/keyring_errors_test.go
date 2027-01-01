package secretcrypt

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A mistyped keyring entry is the key itself, and these errors are logged.
func TestAKeyringErrorNeverQuotesItsInput(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for name, c := range map[string]struct{ keys, active string }{
		"no id":             {secret, "1"},
		"swapped":           {secret + ":1", "1"},
		"bad base64":        {"1:" + secret + "!", "1"},
		"key as active id":  {"1:" + secret, secret},
		"second entry, bad": {"1:" + secret + "," + secret, "1"},
	} {
		t.Setenv("ENCRYPTION_KEYS", c.keys)
		t.Setenv("ENCRYPTION_ACTIVE_KEK_ID", c.active)
		_, err := New(strings.Repeat("a", 32))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), secret[:8]) {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
	t.Setenv("ENCRYPTION_KEYS", "1:"+secret)
	t.Setenv("ENCRYPTION_ACTIVE_KEK_ID", "1")
	if _, err := New(strings.Repeat("a", 32)); err != nil {
		t.Fatalf("a good keyring: %v", err)
	}
}
