package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Whoever is woken by an alert finds what to do behind its link: every rule in
// each of the three sets names its section of the alerts guide, and every
// section belongs to a rule.
func TestEveryAlertHasARunbook(t *testing.T) {
	const site = "https://mhmtgngr.github.io/openidx/deployment/alerts/#"
	guide, err := os.ReadFile("../../docs/docs/deployment/alerts.md")
	if err != nil {
		t.Fatal(err)
	}
	unused := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^### (\w+)$`).FindAllStringSubmatch(string(guide), -1) {
		unused[m[1]] = true
	}
	sections := len(unused)

	rule := regexp.MustCompile(`(?m)^\s*- alert: (\w+)$`)
	for _, file := range []string{
		"prometheus/alert_rules.yml",
		"../monitoring/alerts.yml",
		"../kubernetes/helm/openidx/templates/prometheus-rules.yaml",
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		rules := rule.FindAllStringSubmatchIndex(string(src), -1)
		if len(rules) == 0 {
			t.Errorf("%s holds no alert", file)
		}
		for i, at := range rules {
			end := len(src)
			if i+1 < len(rules) {
				end = rules[i+1][0]
			}
			name, body := string(src[at[2]:at[3]]), string(src[at[0]:end])
			if want := `runbook_url: "` + site + strings.ToLower(name) + `"`; !strings.Contains(body, want) {
				t.Errorf("%s: %s lacks %s", file, name, want)
			}
			if !strings.Contains(string(guide), "\n### "+name+"\n") {
				t.Errorf("%s: %s has no section in the alerts guide", file, name)
			}
			delete(unused, name)
		}
	}
	if sections == 0 || len(unused) > 0 {
		t.Errorf("sections of the alerts guide without a rule: %v (of %d)", unused, sections)
	}
}
