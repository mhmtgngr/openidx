package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	"go.uber.org/zap"
)

// Enabling the overlay names the access service's own identity on the Dial
// policy of an SSH entry, and of no other.
func TestEnablingTheOverlayGrantsTheServiceItsDialOnSSHOnly(t *testing.T) {
	for entryType, want := range map[string][]string{
		"ssh": {pamBrokerDialerRole, "@proxy-id"},
		"rdp": {pamBrokerDialerRole},
		"vnc": {pamBrokerDialerRole},
	} {
		var dial []string
		stub := newZitiStub(t).
			ok("GET /edge/management/v1/", `{"data":[]}`).
			ok("GET /edge/management/v1/config-types", `{"data":[{"id":"ct","name":"host.v1"}]}`).
			ok("GET /edge/management/v1/identities", `{"data":[{"id":"proxy-id","name":"access-proxy"}]}`).
			ok("GET /edge/management/v1/services/new", `{"data":{"configs":[]}}`).
			ok("PATCH /edge/management/v1/", `{}`).
			ok("PUT /edge/management/v1/", `{}`).
			ok("POST /edge/management/v1/", `{"data":{"id":"new"}}`)
		stub.on("POST /edge/management/v1/service-policies", func(w http.ResponseWriter, r *http.Request) {
			var p ZitiServicePolicyInfo
			_ = json.NewDecoder(r.Body).Decode(&p)
			if p.Type == "Dial" {
				dial = p.IdentityRoles
			}
			_, _ = io.WriteString(w, `{"data":{"id":"new"}}`)
		})
		s := &Service{logger: zap.NewNop()}
		if err := s.provisionEntryZitiService(context.Background(), zitiManagerAgainst(t, stub, nil),
			"openidx-pam-x", entryType, "192.0.2.10", 22, 14001); err != nil {
			t.Fatalf("%s: %v (%v)", entryType, err, stub.received())
		}
		if !slices.Equal(dial, want) {
			t.Errorf("%s: dial roles %v, want %v", entryType, dial, want)
		}
	}
}
