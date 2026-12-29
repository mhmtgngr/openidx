package access

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The overlay broker's browser-facing address is read from
// GUACAMOLE_ZITI_PUBLIC_URL. A shipped deployment of that broker passes it to
// the access service, empty unless the operator sets it.
func TestTheShippedBrokerDeploymentsPassTheOverlayBrokersPublicAddress(t *testing.T) {
	read := func(path ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "deployments"}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for name, c := range map[string]struct{ file, want string }{
		"the Compose broker overlay": {read("docker", "docker-compose.pam-broker.yml"),
			`(?m)^      - GUACAMOLE_ZITI_PUBLIC_URL=\$\{GUACAMOLE_ZITI_PUBLIC_URL:-\}$`},
		"the chart's access service": {read("kubernetes", "helm", "openidx", "templates", "access-service.yaml"),
			`- name: GUACAMOLE_ZITI_PUBLIC_URL\n\s+value: \{\{ \.Values\.pamBroker\.zitiPublicUrl \| quote \}\}\n`},
		"the chart's values": {read("kubernetes", "helm", "openidx", "values.yaml"),
			`(?m)^  zitiPublicUrl: ""$`},
	} {
		if !regexp.MustCompile(c.want).MatchString(c.file) {
			t.Errorf("%s does not pass GUACAMOLE_ZITI_PUBLIC_URL, empty by default", name)
		}
	}
	// The broker's internal address is never filled in as the public one.
	if strings.Contains(read("docker", "docker-compose.pam-broker.yml"), "GUACAMOLE_ZITI_PUBLIC_URL:-http") {
		t.Error("the Compose overlay gives the public address a default")
	}
}
