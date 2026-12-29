package tray

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/ipc"
)

// StatusLogMessage and StatusLogField are the log line LogStatus writes.
const (
	StatusLogMessage = "tray: status"
	StatusLogField   = "device"
)

// LogStatus records what the status line shows. The tray calls it when that
// changes: the menu itself can only be read by looking at the screen. The state
// is its key, which does not follow the display language.
func LogStatus(logger *zap.Logger, state devicestate.State, line string) {
	logger.Info(StatusLogMessage, zap.String(StatusLogField, string(state)), zap.String("line", line))
}

// shownState is the state behind the status line composeStatus writes.
func shownState(serverKnown bool, st *ipc.Status) devicestate.State {
	if st == nil && !serverKnown {
		return devicestate.NotEnrolled
	}
	return devicestate.FromService(st)
}

// composeStatus is the tray's one-line status, from the sign-in state, whether
// a server is known (the device is enrolled, or --server was passed), and the
// service's answer over the pipe (nil when the service did not answer).
//
// It is a pure function so the wording can be tested without a tray. The
// not-enrolled case says what to do, because the tray now starts on a fresh
// install, before any enrolment, and "device: unknown" told the person
// nothing.
func composeStatus(signedIn, serverKnown bool, st *ipc.Status) string {
	// The device comes first and the person last: a device with nobody signed in
	// is working as designed (the tunnel carries its traffic under the device's
	// own identity), so "not signed in" is information, not the headline.
	person := T.SignedOutNote
	if signedIn {
		person = T.SignedIn
	}
	if st == nil {
		if !serverKnown {
			return T.NotEnrolledStatus
		}
		return T.DevNoService + " · " + person
	}
	state := devicestate.FromService(st)
	dev := fmt.Sprintf(T.DevicePrefix, state.In(T.Lang).Word)
	switch state {
	case devicestate.NotEnrolled:
		return T.NotEnrolledStatus
	case devicestate.Revoked:
	case devicestate.CredentialInvalid:
		dev += " · " + T.ReEnrollHint
	default:
		if st.ZitiEnrolled {
			dev += " · ziti"
		}
		// A suspended device's posture note is its state, already said.
		if note := postureNote(st); note != "" && state != devicestate.Suspended {
			dev += " · " + note
		}
	}
	return dev + " · " + person
}
