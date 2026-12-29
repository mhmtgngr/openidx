package tray

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/ipc"
)

func TestComposeStatus(t *testing.T) {
	cases := []struct {
		name        string
		signedIn    bool
		serverKnown bool
		st          *ipc.Status
		want        string
	}{
		{"fresh install, no service answer", false, false, nil, "Not enrolled · open your enrollment link"},
		{"service says not enrolled", false, true, &ipc.Status{Enrolled: false}, "Not enrolled · open your enrollment link"},
		{"enrolled, signed out", false, true, &ipc.Status{Enrolled: true, EnrollmentStatus: "active"}, "device: Enrolled · not signed in (only My Connections needs it)"},
		{"trusted", true, true, &ipc.Status{Enrolled: true, EnrollmentStatus: "active", DeviceTrusted: true}, "device: Trusted · Signed in"},
		{"waiting for approval", true, true, &ipc.Status{Enrolled: true, EnrollmentStatus: "pending"}, "device: Waiting for approval · Signed in"},
		{"the server has not said", true, true, &ipc.Status{Enrolled: true}, "device: Cannot check with the server · Signed in"},
		{"enrolled with ziti, signed in", true, true, &ipc.Status{Enrolled: true, ZitiEnrolled: true, EnrollmentStatus: "active"}, "device: Enrolled · ziti · Signed in"},
		{"revoked", true, true, &ipc.Status{Enrolled: true, Revoked: true}, "device: Revoked · Signed in"},
		{"credential refused", false, true, &ipc.Status{Enrolled: true, AuthInvalid: true}, "device: Not accepted · enroll it again · not signed in (only My Connections needs it)"},
		{"revoked wins over a refused credential", true, true, &ipc.Status{Enrolled: true, Revoked: true, AuthInvalid: true}, "device: Revoked · Signed in"},
		{"server known, service not answering", true, true, nil, "device: the OpenIDX service is not answering · Signed in"},
		{"enrolled, a critical check fails", true, true, &ipc.Status{Enrolled: true, ComplianceStatus: "non_compliant", EnrollmentStatus: "active",
			Issues: []ipc.PostureIssue{{Check: "disk_encryption", Severity: "critical", Status: "fail"}}},
			"device: Enrolled · NOT COMPLIANT · Signed in"},
		{"enrolled, suspended", true, true, &ipc.Status{Enrolled: true, EnforcementPolicy: "block"},
			"device: On hold · Signed in"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := composeStatus(tc.signedIn, tc.serverKnown, tc.st); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The device and the person are two independent facts. A device with nobody
// signed in works (the tunnel runs under the device's own identity), so the
// line leads with the device and says "not signed in" as information, in both
// languages, never as the headline.
func TestComposeStatusLeadsWithTheDeviceAndSaysSignedOutAsInformation(t *testing.T) {
	enrolled := &ipc.Status{Enrolled: true, ZitiEnrolled: true, EnrollmentStatus: "active"}
	for _, tab := range []*strs{&enStrings, &trStrings} {
		old := T
		T = tab
		out := composeStatus(false, true, enrolled)
		T = old
		device := fmt.Sprintf(tab.DevicePrefix, devicestate.Enrolled.In(tab.Lang).Word)
		if !strings.HasPrefix(out, device) {
			t.Errorf("%s: %q does not lead with the device", tab.Lang, out)
		}
		if !strings.HasSuffix(out, tab.SignedOutNote) {
			t.Errorf("%s: %q does not end with the signed-out note", tab.Lang, out)
		}
		if strings.HasPrefix(out, tab.NotSignedIn) {
			t.Errorf("%s: %q leads with 'not signed in' as if it were the fault", tab.Lang, out)
		}
	}
	if enStrings.SignedOutNote == trStrings.SignedOutNote || enStrings.DevicePrefix == trStrings.DevicePrefix {
		t.Error("the device and person parts are not translated")
	}
}

// The tray says each device state with the shared word, in both languages.
func TestComposeStatusSaysEveryStateInTheSharedWords(t *testing.T) {
	statuses := map[devicestate.State]*ipc.Status{
		devicestate.NotEnrolled:       {},
		devicestate.Pending:           {Enrolled: true, EnrollmentStatus: "pending"},
		devicestate.Enrolled:          {Enrolled: true, EnrollmentStatus: "active"},
		devicestate.Trusted:           {Enrolled: true, EnrollmentStatus: "active", DeviceTrusted: true},
		devicestate.Revoked:           {Enrolled: true, Revoked: true},
		devicestate.Suspended:         {Enrolled: true, EnrollmentStatus: "suspended"},
		devicestate.CredentialInvalid: {Enrolled: true, AuthInvalid: true},
		devicestate.Unknown:           {Enrolled: true},
	}
	old := T
	defer func() { T = old }()
	for _, tab := range []*strs{&enStrings, &trStrings} {
		T = tab
		for _, state := range devicestate.All {
			st, ok := statuses[state]
			if !ok {
				t.Fatalf("no case for %s", state)
			}
			if out := composeStatus(true, true, st); !strings.Contains(out, state.In(tab.Lang).Word) {
				t.Errorf("%s: %s reads %q", tab.Lang, state, out)
			}
		}
	}
}

// The log names the state the status line shows, in words no language changes.
func TestShownState(t *testing.T) {
	for _, tc := range []struct {
		serverKnown bool
		st          *ipc.Status
		want        devicestate.State
	}{
		{true, &ipc.Status{Enrolled: true, EnrollmentStatus: "active"}, devicestate.Enrolled},
		{true, &ipc.Status{Enrolled: true, Revoked: true}, devicestate.Revoked},
		{true, &ipc.Status{Enrolled: true, AuthInvalid: true}, devicestate.CredentialInvalid},
		{false, &ipc.Status{}, devicestate.NotEnrolled},
		{false, nil, devicestate.NotEnrolled},
		{true, nil, devicestate.Unknown},
	} {
		if got := shownState(tc.serverKnown, tc.st); got != tc.want {
			t.Errorf("shownState(%v, %+v) = %q, want %q", tc.serverKnown, tc.st, got, tc.want)
		}
	}
}
