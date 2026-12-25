package config

import (
	"strings"
	"testing"
)

// A governance check that steps aside for OPA asks OPADecides. If observing
// counted as deciding, nothing would.
func TestOPADecidesOnlyWhenItEnforces(t *testing.T) {
	for _, tc := range []struct {
		enabled bool
		mode    string
		want    bool
	}{
		{false, "enforce", false}, {false, "observe", false},
		{true, "enforce", true}, {true, "", true},
		{true, "observe", false}, {true, " Observe ", false},
	} {
		c := &Config{EnableOPAAuthz: tc.enabled, OPAAuthzMode: tc.mode}
		if got := c.OPADecides(); got != tc.want {
			t.Errorf("enabled=%v mode=%q: OPADecides() = %v, want %v", tc.enabled, tc.mode, got, tc.want)
		}
		if reported := strings.Contains(strings.Join(c.ReportModeGates(), "\n"), "OPA"); reported == tc.want {
			t.Errorf("enabled=%v mode=%q: reported as open is %v", tc.enabled, tc.mode, reported)
		}
	}
	if (*Config)(nil).OPADecides() {
		t.Error("no configuration decides nothing")
	}
}

func TestAnUnknownOPAModeIsRefused(t *testing.T) {
	for mode, ok := range map[string]bool{"": true, "observe": true, "Enforce": true, "off": false, "enfroce": false} {
		if err := validateOPAAuthzMode(&Config{OPAAuthzMode: mode}); (err == nil) != ok {
			t.Errorf("OPA_AUTHZ_MODE=%q: %v", mode, err)
		}
	}
}
