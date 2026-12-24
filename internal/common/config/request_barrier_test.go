package config

import (
	"strings"
	"testing"
)

// ACCESS_REQUEST_BARRIER is observe or enforce. There is no off, and a value
// that is neither does not start.
func TestAccessRequestBarrierSetting(t *testing.T) {
	for _, value := range []string{"", "observe", "enforce", " Enforce "} {
		c := &Config{DatabaseURL: "postgres://db.example.com/x", Port: 8007, AccessRequestBarrier: value}
		if err := validate(c); err != nil {
			t.Errorf("%q: %v", value, err)
		}
	}
	for _, value := range []string{"off", "enfroce", "true"} {
		c := &Config{DatabaseURL: "postgres://db.example.com/x", Port: 8007, AccessRequestBarrier: value}
		if err := validate(c); err == nil || !strings.Contains(err.Error(), "ACCESS_REQUEST_BARRIER") {
			t.Errorf("%q: %v; want a refusal naming the setting", value, err)
		}
	}

	t.Run("default", func(t *testing.T) {
		t.Setenv("ACCESS_REQUEST_BARRIER", "")
		cfg, err := Load("access-service")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.AccessRequestBarrier != "observe" {
			t.Errorf("default = %q, want observe", cfg.AccessRequestBarrier)
		}
	})
	t.Run("from the environment", func(t *testing.T) {
		t.Setenv("ACCESS_REQUEST_BARRIER", "enforce")
		cfg, err := Load("access-service")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.AccessRequestBarrier != "enforce" {
			t.Errorf("= %q, want enforce", cfg.AccessRequestBarrier)
		}
	})

	open := strings.Join((&Config{}).ReportModeGates(), "\n")
	if !strings.Contains(open, "ACCESS_REQUEST_BARRIER=observe") {
		t.Errorf("observe is not reported as an open gate:\n%s", open)
	}
	if strings.Contains(strings.Join((&Config{AccessRequestBarrier: "enforce"}).ReportModeGates(), "\n"), "ACCESS_REQUEST_BARRIER") {
		t.Error("enforce is reported as an open gate")
	}
}
