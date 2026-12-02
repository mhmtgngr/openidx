package tray

import (
	"errors"
	"fmt"
	"testing"

	"github.com/openidx/openidx/agent/internal/desktoppam"
)

func TestRefusalActionFor(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want refusalAction
	}{
		{"stale factor offers a fresh sign-in", fmt.Errorf("%w: x", desktoppam.ErrStepUpRequired), actionSignInFresh},
		{"unapproved entry offers a request", fmt.Errorf("%w: x", desktoppam.ErrApprovalRequired), actionRequestAccess},
		{"an ended session signs in and connects again", desktoppam.ErrNotSignedIn, actionSignIn},
		{"any other refusal is told", &desktoppam.Refusal{Status: 403, Code: "ztna_required_direct_reach"}, actionTell},
		{"a network error is told", errors.New("dial tcp: refused"), actionTell},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := refusalActionFor(tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The server's diagnosis is asked for only when the server answered and the
// tray has no flow of its own for the answer.
func TestWantsDiagnosis(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"a refusal the tray has no flow for", &desktoppam.Refusal{Status: 403, Code: "device_gate"}, true},
		{"a server error", &desktoppam.Refusal{Status: 502}, true},
		{"an ended session signs in instead", desktoppam.ErrNotSignedIn, false},
		{"a stale factor signs in instead", fmt.Errorf("%w: x", desktoppam.ErrStepUpRequired), false},
		{"an unapproved entry requests instead", fmt.Errorf("%w: x", desktoppam.ErrApprovalRequired), false},
		{"a written reason is asked instead", fmt.Errorf("%w: x", desktoppam.ErrJustificationRequired), false},
		{"no answer from the server: nobody to ask", errors.New("dial tcp: refused"), false},
	}
	for _, tc := range cases {
		if got := wantsDiagnosis(tc.err); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}
