package docker

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeNeeds struct {
	Services map[string]struct {
		Profiles  []string  `yaml:"profiles"`
		DependsOn yaml.Node `yaml:"depends_on"`
	} `yaml:"services"`
}

// Compose refuses the whole project when a service depends on one that no
// enabled profile starts. The production overlay puts services behind profiles,
// so whatever outside a profile depends on them says required: false.
func TestTheProductionOverlayDependsOnNothingAProfileHides(t *testing.T) {
	profiles := map[string][]string{}
	optional := map[string]map[string]bool{}
	for _, file := range []string{"docker-compose.yml", "docker-compose.prod.yml"} {
		var c composeNeeds
		if err := yaml.Unmarshal([]byte(readAppsFile(t, file)), &c); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for name, svc := range c.Services {
			profiles[name] = append(profiles[name], svc.Profiles...)
			if optional[name] == nil {
				optional[name] = map[string]bool{}
			}
			switch svc.DependsOn.Kind {
			case yaml.SequenceNode:
				for _, dep := range svc.DependsOn.Content {
					optional[name][dep.Value] = false
				}
			case yaml.MappingNode:
				var deps map[string]struct {
					Required *bool `yaml:"required"`
				}
				if err := svc.DependsOn.Decode(&deps); err != nil {
					t.Fatalf("%s: %s: %v", file, name, err)
				}
				for dep, d := range deps {
					optional[name][dep] = d.Required != nil && !*d.Required
				}
			}
		}
	}
	hidden := 0
	for name, deps := range optional {
		for dep, opt := range deps {
			if len(profiles[dep]) == 0 {
				continue
			}
			covered := len(profiles[name]) > 0
			for _, p := range profiles[name] {
				covered = covered && slices.Contains(profiles[dep], p)
			}
			if covered {
				continue
			}
			hidden++
			if !opt {
				t.Errorf("%s (profiles %v) requires %s, which only %v starts", name, profiles[name], dep, profiles[dep])
			}
		}
	}
	if hidden == 0 {
		t.Error("no dependency on a service behind a profile was found; the check sees nothing")
	}
}

// The template names every variable Compose refuses to start without, and
// fill-env-secrets.sh replaces each placeholder.
func TestTheProductionTemplateAndItsSecrets(t *testing.T) {
	template := readAppsFile(t, ".env.production")
	setting := regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=(.*)$`)
	read := func(env string) map[string]string {
		m := map[string]string{}
		for _, kv := range setting.FindAllStringSubmatch(env, -1) {
			m[kv[1]] = kv[2]
		}
		return m
	}
	before := read(template)
	for _, file := range []string{"docker-compose.yml", "docker-compose.prod.yml"} {
		for _, need := range regexp.MustCompile(`\$\{([A-Z0-9_]+):\?`).FindAllStringSubmatch(readAppsFile(t, file), -1) {
			if before[need[1]] == "" {
				t.Errorf("%s requires %s, which .env.production does not set", file, need[1])
			}
		}
	}

	env := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(env, []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	fill := func() string {
		if out, err := exec.Command("bash", "../../scripts/fill-env-secrets.sh", env).CombinedOutput(); err != nil {
			t.Fatalf("fill-env-secrets.sh: %v\n%s", err, out)
		}
		b, err := os.ReadFile(env)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	filled := fill()
	after, seen := read(filled), map[string]string{}
	for name, was := range before {
		now := after[name]
		switch {
		case !strings.HasPrefix(was, "CHANGE_THIS"):
			if now != was {
				t.Errorf("%s was changed from %q to %q", name, was, now)
			}
		case name == "VAULT_KEK":
			if key, err := base64.StdEncoding.DecodeString(now); err != nil || len(key) != 32 {
				t.Errorf("VAULT_KEK = %q, want the base64 of 32 bytes", now)
			}
		case !regexp.MustCompile(`^[A-Za-z0-9]{32}$`).MatchString(now):
			t.Errorf("%s = %q, want 32 letters and digits", name, now)
		case name != "ELASTICSEARCH_PASSWORD":
			if other := seen[now]; other != "" {
				t.Errorf("%s and %s share a secret", name, other)
			}
			seen[now] = name
		}
	}
	if after["ELASTIC_PASSWORD"] != after["ELASTICSEARCH_PASSWORD"] {
		t.Error("the two names of the Elasticsearch password differ")
	}
	if fill() != filled {
		t.Error("a second run changed the file")
	}
}
