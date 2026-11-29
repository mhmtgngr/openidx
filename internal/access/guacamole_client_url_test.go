package access

import (
	"encoding/base64"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// Guacamole's web client parses #/client/<id> as base64(id NUL type NUL
// dataSource) and only falls back to a raw id when the base64 decode THROWS.
// A one-digit id ("1") fails atob and so works raw; a two-digit id ("86") is
// valid base64, decodes to garbage with no type, and the tunnel is refused with
// "Illegal identifier - unknown type". Every connection past id 9 was therefore
// unlaunchable from PAM. The URL must carry the encoded identifier.
func TestClientURLsCarryEncodedIdentifier(t *testing.T) {
	gc := &GuacamoleClient{
		publicBaseURL: "https://guac.example", dataSource: "postgresql",
		authToken: "shared", logger: zap.NewNop(),
	}
	for _, id := range []string{"1", "9", "10", "86", "123"} {
		want := base64.RawURLEncoding.EncodeToString([]byte(id + "\x00c\x00postgresql"))
		for name, got := range map[string]string{
			"shared":  gc.GetConnectionURL(id),
			"peruser": gc.GetConnectionURLForClient(id, ""),
		} {
			prefix := "https://guac.example/#/client/" + want + "?token="
			if !strings.HasPrefix(got, prefix) {
				t.Errorf("%s id %s: got %q, want prefix %q", name, id, got, prefix)
			}
		}
	}
}

func TestClientIdentifierDefaultsDataSource(t *testing.T) {
	gc := &GuacamoleClient{publicBaseURL: "https://g", authToken: "t", logger: zap.NewNop()}
	want := base64.RawURLEncoding.EncodeToString([]byte("86\x00c\x00postgresql"))
	if got := gc.GetConnectionURL("86"); !strings.Contains(got, "/#/client/"+want+"?") {
		t.Errorf("no dataSource known: got %q", got)
	}
}
