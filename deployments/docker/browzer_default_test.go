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
