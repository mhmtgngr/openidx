package docker

// The access service refuses a publish target that is one of the platform's own
// services. It knows the ones it dials; the rest it is told in
// PUBLISH_PLATFORM_HOSTS, by each compose file. These tests read the files, so a
// service added later without being added to the list fails here.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// publishableServices exist to be published, so they are not on the list.
var publishableServices = []string{
	// The demonstration applications of the reference and production files.
	"demo-app", "openidx-demo-app", "simple-web", "openidx-simple-web",
}

// publishableFiles hold applications to publish, not platform services: the
// Windows host whose applications are published.
var publishableFiles = []string{"docker-compose.windows-apphost.yml"}

// accessInstalls are the ways the access service is deployed with compose: the
// file that gives it PUBLISH_PLATFORM_HOSTS, and every file whose services can
// run beside it.
var accessInstalls = []struct {
	name, envFile string
	files         []string
}{
	{"lite", "docker-compose.lite.yml",
		[]string{"docker-compose.lite.yml", "docker-compose.lite.apps.yml"}},
	{"reference", "docker-compose.yml",
		[]string{"docker-compose.yml", "docker-compose.infra.yml", "docker-compose.pam-broker.yml", "docker-compose.ziti-ha.yml"}},
	// Production is the reference file with the production file over it: the
	// latter's value replaces the former's, so it names both.
	{"production", "docker-compose.prod.yml",
		[]string{"docker-compose.yml", "docker-compose.prod.yml", "docker-compose.pam-broker.yml", "docker-compose.ziti-ha.yml"}},
}

type composeFile struct {
	Services map[string]struct {
		ContainerName string    `yaml:"container_name"`
		Environment   yaml.Node `yaml:"environment"`
	} `yaml:"services"`
}

func readCompose(t *testing.T, name string) composeFile {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var f composeFile
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

// accessEnv is the access service's environment as written in the file, in
// either of compose's two forms.
func accessEnv(t *testing.T, name string) map[string]string {
	t.Helper()
	node := readCompose(t, name).Services["access-service"].Environment
	out := map[string]string{}
	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			k, v, _ := strings.Cut(item.Value, "=")
			out[k] = v
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			out[node.Content[i].Value] = node.Content[i+1].Value
		}
	default:
		t.Fatalf("%s: access-service has no environment", name)
	}
	return out
}

func TestEveryComposeServiceIsDeclaredAsAPlatformHost(t *testing.T) {
	for _, in := range accessInstalls {
		value := accessEnv(t, in.envFile)["PUBLISH_PLATFORM_HOSTS"]
		if !strings.HasSuffix(value, ",${PUBLISH_PLATFORM_HOSTS_EXTRA:-}") {
			t.Errorf("%s: PUBLISH_PLATFORM_HOSTS = %q, want the operator's PUBLISH_PLATFORM_HOSTS_EXTRA appended", in.name, value)
		}
		declared := strings.Split(value, ",")
		for _, file := range in.files {
			for service, def := range readCompose(t, file).Services {
				for _, n := range []string{service, def.ContainerName} {
					switch {
					case n == "":
					case slices.Contains(publishableServices, n):
						if slices.Contains(declared, n) {
							t.Errorf("%s: %s exists to be published and is declared as a platform host", in.name, n)
						}
					case !slices.Contains(declared, n):
						t.Errorf("%s: %s (%s) is not in the access service's PUBLISH_PLATFORM_HOSTS", in.name, n, file)
					}
				}
			}
		}
	}
}

func TestEveryComposeFileIsCoveredByAnInstall(t *testing.T) {
	files, err := filepath.Glob("docker-compose*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no compose files: %v", err)
	}
	covered := slices.Clone(publishableFiles)
	for _, in := range accessInstalls {
		covered = append(covered, in.files...)
	}
	for _, f := range files {
		if !slices.Contains(covered, f) {
			t.Errorf("%s: add it to an install in accessInstalls, so its services are checked", f)
		}
	}
}

// Every setting the documents tell an operator to set for the access service
// reaches it in every install.
func TestTheDocumentedAccessSettingsReachTheAccessService(t *testing.T) {
	for _, in := range accessInstalls {
		env := accessEnv(t, in.envFile)
		for _, name := range []string{
			"CSRF_TRUSTED_DOMAIN", "BROWZER_ENABLED", "ACCESS_REQUEST_BARRIER", "ACCESS_ASSIGNMENT_ENFORCE",
			"ACCESS_APPS_DOMAIN", "OIDX_TRUSTED_PROXIES", "PUBLISH_PLATFORM_HOSTS",
		} {
			value, ok := env[name]
			if !ok {
				t.Errorf("%s: access-service is not given %s", in.name, name)
			} else if !strings.Contains(value, "${") {
				t.Errorf("%s: %s=%q cannot be set by the operator", in.name, name, value)
			}
		}
	}
}
