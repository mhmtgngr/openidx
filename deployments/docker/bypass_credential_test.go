package docker

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// withoutBypassCredential names the services of a compose file that connect as
// openidx_app and are not given the bypass role. bootstrap.sql creates that
// role, so migration 231 takes the setting out of the policies, and a service
// without the credential then sees no row in any cross-organization lookup: a
// published application answers 404, and no background job finds work.
func withoutBypassCredential(t *testing.T, compose []byte) (missing []string, checked int) {
	t.Helper()
	var file struct {
		Services map[string]struct {
			Environment yaml.Node `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &file); err != nil {
		t.Fatal(err)
	}
	for name, svc := range file.Services {
		var env []string
		if svc.Environment.Kind != yaml.SequenceNode {
			continue
		}
		if err := svc.Environment.Decode(&env); err != nil {
			t.Fatal(err)
		}
		app, bypass := false, false
		for _, e := range env {
			app = app || strings.HasPrefix(e, "DATABASE_URL=postgres://openidx_app:")
			bypass = bypass || strings.HasPrefix(e, "DATABASE_BYPASS_URL=postgres://openidx_bypass:")
		}
		if !app {
			continue
		}
		checked++
		if !bypass {
			missing = append(missing, name)
		}
	}
	return missing, checked
}

func TestEveryServiceOnTheApplicationRoleHasTheBypassCredential(t *testing.T) {
	for _, path := range []string{"docker-compose.yml", "docker-compose.prod.yml", liteComposePath} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		missing, checked := withoutBypassCredential(t, body)
		if checked < 7 {
			t.Errorf("%s: found %d services on openidx_app, expected at least 7", path, checked)
		}
		if len(missing) > 0 {
			t.Errorf("%s: no DATABASE_BYPASS_URL on %v", path, missing)
		}
		if !strings.Contains(string(body), "OPENIDX_BYPASS_PASSWORD: ${OPENIDX_BYPASS_PASSWORD:?") {
			t.Errorf("%s: PostgreSQL is not given the bypass role's password", path)
		}
	}

	missing, _ := withoutBypassCredential(t, []byte("services:\n  a:\n    environment:\n      - DATABASE_URL=postgres://openidx_app:x@postgres/openidx\n"))
	if len(missing) != 1 {
		t.Errorf("a service without the credential passed: %v", missing)
	}
}
