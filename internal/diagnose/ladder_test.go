package diagnose

import (
	"strings"
	"testing"
)

func ladderYes() *bool { b := true; return &b }
func ladderNo() *bool  { b := false; return &b }

// goodDevice is an approved, reporting, compliant device.
func goodDevice() *DeviceFacts {
	return &DeviceFacts{Status: DeviceActive, Live: true, Compliant: ladderYes(), TunnelState: "healthy"}
}

func goodService() *ServiceFacts {
	return &ServiceFacts{Exists: true, HasTerminator: true, DialAllowed: true, PortOpen: ladderYes()}
}

// ladderString renders a ladder as "network=pass agent=fail[CODE,CODE] ...".
func ladderString(v Verdict) string {
	var parts []string
	for _, r := range v.Ladder {
		s := string(r.Stage) + "=" + string(r.State)
		if len(r.Causes) > 0 {
			s += "[" + strings.Join(r.Causes, ",") + "]"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func TestStagesOrder(t *testing.T) {
	var got []string
	for _, s := range Stages() {
		got = append(got, string(s))
	}
	if strings.Join(got, " ") != "network agent tunnel device_trust person entitlement service" {
		t.Fatalf("stages = %v", got)
	}
}

func TestEveryCauseHasAStage(t *testing.T) {
	for _, code := range AllCauses() {
		if code == CauseUnknown {
			if StageOf(code) != "" {
				t.Errorf("UNKNOWN is not a rung")
			}
			continue
		}
		if StageOf(code) == "" {
			t.Errorf("%s has no stage", code)
		}
	}
}

func TestLadderAllPass(t *testing.T) {
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes(nil), Device: goodDevice(),
		Access: &AccessFacts{Assigned: true}, Service: goodService(),
	})
	want := "network=pass agent=pass tunnel=pass device_trust=pass person=pass entitlement=pass service=pass"
	if got := ladderString(v); got != want || !v.Healthy {
		t.Fatalf("healthy=%v ladder = %s", v.Healthy, got)
	}
}

func TestLadderFirstFailThenSkipped(t *testing.T) {
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes([]string{"TUNNEL_DOWN"}), Device: goodDevice(),
		Access: &AccessFacts{Assigned: false}, Service: goodService(),
	})
	want := "network=pass agent=pass tunnel=fail[TUNNEL_DOWN] device_trust=skipped person=skipped entitlement=skipped[NOT_ASSIGNED] service=skipped"
	if got := ladderString(v); got != want {
		t.Fatalf("ladder = %s", got)
	}
	var codes []string
	for _, c := range v.Causes {
		codes = append(codes, c.Code)
	}
	if strings.Join(codes, ",") != "TUNNEL_DOWN,NOT_ASSIGNED" {
		t.Errorf("causes = %v", codes)
	}
}

func TestLadderOfflineDevice(t *testing.T) {
	v := Evaluate(Evidence{
		Device: &DeviceFacts{Status: DeviceActive, Live: false},
		Access: &AccessFacts{Assigned: true},
	})
	want := "network=unknown agent=fail[DEVICE_OFFLINE] tunnel=skipped device_trust=skipped person=skipped entitlement=skipped service=skipped"
	if got := ladderString(v); got != want {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderUnknownWithoutEvidence(t *testing.T) {
	v := Evaluate(Evidence{
		Device: &DeviceFacts{Status: DeviceActive, Live: true},
		Access: &AccessFacts{Assigned: true},
	})
	// device_trust passes: the target asks no trusted device, and the device is approved.
	want := "network=unknown agent=pass tunnel=unknown device_trust=pass person=pass entitlement=pass service=unknown"
	if got := ladderString(v); got != want {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderNoDevice(t *testing.T) {
	v := Evaluate(Evidence{Access: &AccessFacts{Assigned: true}})
	if got := ladderString(v); !strings.HasPrefix(got, "network=unknown agent=fail[NO_DEVICE] tunnel=skipped") {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderApprovalAndModerator(t *testing.T) {
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes(nil), Device: goodDevice(),
		Access: &AccessFacts{Assigned: true, ApprovalRequired: true, ModeratorRequired: true}, Service: goodService(),
	})
	if got := ladderString(v); !strings.Contains(got, "entitlement=fail[APPROVAL_REQUIRED,MODERATOR_REQUIRED] service=skipped") {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderServiceFindings(t *testing.T) {
	svc := goodService()
	svc.CredentialMissing, svc.PortOpen = true, ladderNo()
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes(nil), Device: goodDevice(),
		Access: &AccessFacts{Assigned: true}, Service: svc,
	})
	if got := ladderString(v); !strings.HasSuffix(got, "entitlement=pass service=fail[TARGET_PORT_CLOSED,CREDENTIAL_MISSING]") {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderPortNotProbedIsNotAFinding(t *testing.T) {
	svc := goodService()
	svc.PortOpen = nil
	v := Evaluate(Evidence{Bundle: BundleFromCodes(nil), Device: goodDevice(), Access: &AccessFacts{Assigned: true}, Service: svc})
	if got := ladderString(v); !strings.HasSuffix(got, "service=pass") {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderNotAssignedHidesService(t *testing.T) {
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes(nil), Device: goodDevice(),
		Access:  &AccessFacts{Assigned: false, ApprovalRequired: true},
		Service: &ServiceFacts{Exists: true, HasTerminator: true, DialAllowed: true, CredentialMissing: true, PortOpen: ladderNo()},
	})
	for _, c := range v.Causes {
		if c.Code != CauseNotAssigned {
			t.Errorf("someone not assigned is told %s", c.Code)
		}
	}
	if got := ladderString(v); !strings.HasSuffix(got, "entitlement=fail[NOT_ASSIGNED] service=skipped") {
		t.Fatalf("ladder = %s", got)
	}
}

func TestLadderPostureOnDeviceTrustRung(t *testing.T) {
	d := goodDevice()
	d.Compliant = ladderNo()
	v := Evaluate(Evidence{Bundle: BundleFromCodes(nil), Device: d, Access: &AccessFacts{Assigned: true, DeviceTrustRequired: true}})
	if got := ladderString(v); !strings.Contains(got, "tunnel=pass device_trust=fail[POSTURE_FAIL] person=skipped") {
		t.Fatalf("ladder = %s", got)
	}
}

// The order of Causes is what every earlier caller reads; the ladder is new
// and must not move it.
func TestCausesOrderUnchanged(t *testing.T) {
	d := goodDevice()
	d.Compliant, d.Outdated = ladderNo(), true
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes([]string{"TUNNEL_DOWN", "DNS_FAIL"}), Device: d,
		Access: &AccessFacts{Assigned: true, StepUpRequired: true, DeviceTrustRequired: true},
	})
	var codes []string
	for _, c := range v.Causes {
		codes = append(codes, c.Code)
	}
	if strings.Join(codes, ",") != "DNS_FAIL,TUNNEL_DOWN,AGENT_OUTDATED,POSTURE_FAIL,STEPUP_REQUIRED" {
		t.Fatalf("causes = %v", codes)
	}
}

// A side that could only be looked at in part is not a pass: a rung nobody
// finished examining says so, unless what was seen is already a finding.
func TestLadderPartialEvidenceIsUnknown(t *testing.T) {
	svc := goodService()
	svc.PortOpen, svc.Partial = nil, true
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes(nil), Device: goodDevice(),
		Access: &AccessFacts{Assigned: true, Partial: true}, Service: svc,
	})
	if got := ladderString(v); !strings.HasSuffix(got, "person=pass entitlement=unknown service=unknown") {
		t.Fatalf("ladder = %s", got)
	}
	svc.CredentialMissing = true
	v = Evaluate(Evidence{Bundle: BundleFromCodes(nil), Device: goodDevice(), Access: &AccessFacts{Assigned: true}, Service: svc})
	if got := ladderString(v); !strings.HasSuffix(got, "service=fail[CREDENTIAL_MISSING]") {
		t.Fatalf("a finding on a partly seen side is still a finding: %s", got)
	}
}

// A place that opens without the device (a browser-brokered privileged entry
// with no device gate, a browser application, a link): what is wrong with
// the device is still said, as advice, and it stops nothing.
func TestLadderDeviceNotNeededIsAdvice(t *testing.T) {
	v := Evaluate(Evidence{
		Bundle: BundleFromCodes([]string{"TUNNEL_DOWN"}), Device: goodDevice(),
		Access: &AccessFacts{Assigned: true}, Service: goodService(),
		DeviceNotNeeded: true,
	})
	want := "network=pass agent=pass tunnel=advisory[TUNNEL_DOWN] device_trust=pass person=pass entitlement=pass service=pass"
	if got := ladderString(v); got != want {
		t.Fatalf("ladder = %s", got)
	}
	// No device at all: the agent rung advises, the place is still judged.
	v = Evaluate(Evidence{Access: &AccessFacts{Assigned: false}, DeviceNotNeeded: true})
	if got := ladderString(v); !strings.HasPrefix(got, "network=unknown agent=advisory[NO_DEVICE]") ||
		!strings.Contains(got, "entitlement=fail[NOT_ASSIGNED]") {
		t.Fatalf("ladder = %s", got)
	}
}

// Without the flag nothing changes: the device rungs stop the ladder.
func TestLadderDeviceNeededByDefault(t *testing.T) {
	v := Evaluate(Evidence{Bundle: BundleFromCodes([]string{"TUNNEL_DOWN"}), Device: goodDevice(), Access: &AccessFacts{Assigned: true}})
	if got := ladderString(v); !strings.Contains(got, "tunnel=fail[TUNNEL_DOWN] device_trust=skipped") {
		t.Fatalf("ladder = %s", got)
	}
}
