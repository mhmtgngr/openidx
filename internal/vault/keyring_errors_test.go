package vault

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A mistyped keyring entry is the key itself, and these errors are logged.
func TestAKeyringErrorNeverQuotesItsInput(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for name, keys := range map[string]string{
		"no id":   secret,
		"swapped": secret + ":1",
		"bad key": "1:" + secret + "!",
	} {
		_, err := newKeyring(keys, 1, "")
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), secret[:8]) {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
	if _, err := newKeyring("1:"+secret, 1, ""); err != nil {
		t.Fatalf("a good keyring: %v", err)
	}
}
