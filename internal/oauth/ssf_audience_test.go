package oauth

import (
	"context"
	"testing"
)

func TestASecurityEventIsForTheReceiverItNames(t *testing.T) {
	tctx := NewTestOIDCContext(t)
	defer tctx.Cleanup()
	svc := tctx.Service
	accepted := func(aud string) bool {
		set, _, err := svc.BuildSET(aud, EventSessionRevoked, "a@example.com", "u", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.validateInboundSET(context.Background(), set)
		return err == nil
	}
	if !accepted(svc.issuer) {
		t.Error("an event for this installation was refused")
	}
	for _, aud := range []string{"https://other.example.com", ""} {
		if accepted(aud) {
			t.Errorf("an event for %q was accepted", aud)
		}
	}

	svc.ssfReceiverConfig = SSFReceiverConfig{Issuer: "https://up.example.com", Audience: "tenant-7"}
	for _, tc := range []struct {
		iss, aud string
		want     bool
	}{
		{"https://up.example.com", "tenant-7", true},
		{"https://up.example.com", svc.issuer, true},
		{"https://up.example.com", "tenant-8", false},
		// The configured name is the upstream's; it does not widen our own.
		{svc.issuer, "tenant-7", false},
	} {
		if got := svc.ssfReceives(tc.iss, []string{tc.aud}); got != tc.want {
			t.Errorf("iss %s aud %s: %v", tc.iss, tc.aud, got)
		}
	}
}
