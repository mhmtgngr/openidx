package config

import (
	"strings"
	"testing"
)

func TestAssistConnectDefaultsToObserve(t *testing.T) {
	cfg, err := loadWith(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AssistConnectMode(); got != "observe" {
		t.Errorf("unset ASSIST_CONNECT = %q, want observe", got)
	}
	if got := (*Config)(nil).AssistConnectMode(); got != "observe" {
		t.Errorf("no config = %q, want observe", got)
	}
}

func TestAssistConnectAcceptsCaseAndSpace(t *testing.T) {
	for in, want := range map[string]string{" On ": "on", "OFF": "off", "observe": "observe", "": "observe"} {
		cfg, err := loadWith(t, map[string]string{"ASSIST_CONNECT": in})
		if err != nil {
			t.Fatalf("ASSIST_CONNECT=%q: %v", in, err)
		}
		if got := cfg.AssistConnectMode(); got != want {
			t.Errorf("ASSIST_CONNECT=%q → %q, want %q", in, got, want)
		}
	}
}

// "enforce" is the word every other gate uses for its strongest setting; here
// it would be a guess at what "on" means, so it stops the service instead.
func TestAssistConnectRefusesUnknown(t *testing.T) {
	for _, v := range []string{"enforce", "yes", "true"} {
		_, err := loadWith(t, map[string]string{"ASSIST_CONNECT": v})
		if err == nil || !strings.Contains(err.Error(), "ASSIST_CONNECT") {
			t.Errorf("ASSIST_CONNECT=%q: err = %v", v, err)
		}
	}
}
