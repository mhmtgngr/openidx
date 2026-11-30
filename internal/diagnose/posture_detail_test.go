package diagnose

import (
	"encoding/json"
	"strings"
	"testing"
)

// A device that fails its posture is told which checks failed, from the
// server's own record: the check's type and whether it stops the device
// (blocking) or starts its grace period. Nothing else about the check (its
// threshold, the expected service) is in the verdict.
func TestPostureFailNamesTheFailedChecks(t *testing.T) {
	no := false
	ev := Evidence{Device: &DeviceFacts{
		Status: DeviceActive, Live: true, Compliant: &no,
		FailedChecks: []PostureCheck{{Check: "antivirus", State: PostureBlocking}, {Check: "disk_encryption", State: PostureGrace}},
	}}
	v := Evaluate(ev)
	var posture *Cause
	for i := range v.Causes {
		if v.Causes[i].Code == CausePostureFail {
			posture = &v.Causes[i]
		}
	}
	if posture == nil {
		t.Fatalf("no POSTURE_FAIL in %+v", v.Causes)
	}
	if len(posture.Details) != 2 || posture.Details[0] != (PostureCheck{"antivirus", PostureBlocking}) {
		t.Errorf("details = %+v", posture.Details)
	}
	raw, _ := json.Marshal(v)
	if !strings.Contains(string(raw), `"details":[{"check":"antivirus","state":"blocking"}`) {
		t.Errorf("json = %s", raw)
	}
	// Other causes carry no details field at all.
	for _, c := range v.Causes {
		if c.Code != CausePostureFail && c.Details != nil {
			t.Errorf("%s carries details", c.Code)
		}
	}
}

// With no failed check on record the cause still stands, with no list.
func TestPostureFailWithoutRecordedChecks(t *testing.T) {
	no := false
	v := Evaluate(Evidence{Device: &DeviceFacts{Status: DeviceActive, Live: true, Compliant: &no}})
	for _, c := range v.Causes {
		if c.Code == CausePostureFail && c.Details != nil {
			t.Errorf("details = %+v", c.Details)
		}
	}
}
