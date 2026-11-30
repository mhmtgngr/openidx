package diagnose

import "testing"

// The device's own view of its network is the first thing the ladder says:
// no network, no internet or a sign-in page each fail the network rung and
// come first in the verdict.
func TestNetworkCausesFromTheDoctor(t *testing.T) {
	for code, want := range map[string]string{
		"NO_NETWORK": CauseNoNetwork, "NO_INTERNET": CauseNoInternet, "CAPTIVE_PORTAL": CauseCaptivePortal,
	} {
		v := Evaluate(Evidence{Device: &DeviceFacts{Status: DeviceActive, Live: true}, Bundle: BundleFromCodes([]string{code, "TCP_BLOCKED"})})
		if v.Primary() != want {
			t.Errorf("%s: primary = %s, want %s", code, v.Primary(), want)
		}
		if StageOf(want) != StageNetwork {
			t.Errorf("%s is on rung %s", want, StageOf(want))
		}
		for _, r := range v.Ladder {
			if r.Stage == StageNetwork && r.State != StateFail {
				t.Errorf("%s: network rung is %s", code, r.State)
			}
		}
	}
}
