package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// BrowZer is off on a new install. The access service reads BROWZER_ENABLED,
// whose code default is false (internal/common/config, TestConfigDefaults).
// The reference compose files used to pass it on as `${BROWZER_ENABLED:-true}`,
// so an operator who set nothing got BrowZer on. The default written into the
// file is what an install gets, so it is pinned here.
//
// Two sides: the line must keep the `${BROWZER_ENABLED:-...}` form so that an
// install which sets the variable keeps its value (the allowed case), and the
// fallback must be false (the refused case: an unset variable is not on).
func TestBrowZerIsOffWhenTheOperatorSetsNothing(t *testing.T) {
	line := regexp.MustCompile(`BROWZER_ENABLED=\$\{BROWZER_ENABLED:-([^}]*)\}`)

	for _, file := range []string{"docker-compose.yml", "docker-compose.prod.yml"} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		found := 0
		for _, l := range strings.Split(string(content), "\n") {
			if !strings.Contains(l, "BROWZER_ENABLED=") {
				continue
			}
			m := line.FindStringSubmatch(l)
			if m == nil {
				t.Errorf("%s: %q does not read BROWZER_ENABLED with a fallback, so an operator's value cannot override a default", file, strings.TrimSpace(l))
				continue
			}
			found++
			if m[1] != "false" {
				t.Errorf("%s: BROWZER_ENABLED falls back to %q when unset; a new install must get BrowZer off", file, m[1])
			}
		}
		if found == 0 {
			t.Errorf("%s: no BROWZER_ENABLED line, so the default is whatever the code says and this test pins nothing", file)
		}
	}
}

// The env templates an operator copies on a new install must not switch
// BrowZer on either. The line is read as written (`BROWZER_ENABLED=false`, or
// `export BROWZER_ENABLED=false`), with a trailing comment and quotes removed.
// Allowed: false. Refused: true, or a line that sets no value at all.
func TestBrowZerEnvTemplatesAreOff(t *testing.T) {
	assign := regexp.MustCompile(`^\s*(?:export\s+)?BROWZER_ENABLED=(.*)$`)

	for _, file := range []string{".env.production", "../apisix-edge/run-access.sh.example"} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		found := 0
		for _, l := range strings.Split(string(content), "\n") {
			m := assign.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			found++
			value := strings.TrimSpace(m[1])
			if i := strings.Index(value, "#"); i >= 0 {
				value = strings.TrimSpace(value[:i])
			}
			value = strings.Trim(value, `"'`)
			if value != "false" {
				t.Errorf("%s: %q turns BrowZer on for a new install; the template must set false", file, strings.TrimSpace(l))
			}
		}
		if found == 0 {
			t.Errorf("%s: no BROWZER_ENABLED assignment, so this template pins nothing", file)
		}
	}
}
