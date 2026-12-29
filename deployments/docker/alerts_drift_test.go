package docker

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	composeRules = "prometheus/alert_rules.yml"
	helmRules    = "../kubernetes/helm/openidx/templates/prometheus-rules.yaml"
	helmValues   = "../kubernetes/helm/openidx/values.yaml"
)

// The rules only the chart has: each reads kube-state-metrics or watches a
// component that only the chart runs.
var kubernetesOnly = []string{
	"DeploymentNoRedundancy",
	"DeploymentReplicasUnavailable",
	"OpenIDXBackupFailing",
	"OpenIDXEdgeCidrSyncFailed",
	"OpenIDXPoolerClientsWaiting",
	"OpenIDXPoolerNoRedundancy",
	"PodDisruptionBudgetAtLimit",
	"PodsNotSpreadAcrossZones",
	"ZitiControllerQuorumAtRisk",
	"ZitiRouterNoRedundancy",
}

type alertRule struct {
	Alert  string            `yaml:"alert"`
	Expr   string            `yaml:"expr"`
	For    string            `yaml:"for"`
	Labels map[string]string `yaml:"labels"`
}

type ruleGroups struct {
	Groups []struct {
		Rules []alertRule `yaml:"rules"`
	} `yaml:"groups"`
}

func (g ruleGroups) byName(t *testing.T) map[string]alertRule {
	t.Helper()
	out := map[string]alertRule{}
	for _, group := range g.Groups {
		for _, r := range group.Rules {
			if _, twice := out[r.Alert]; twice {
				t.Errorf("%s is defined twice in one file", r.Alert)
			}
			out[r.Alert] = r
		}
	}
	return out
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func staleAfterHours(t *testing.T) int {
	t.Helper()
	var values struct {
		Backup struct {
			StaleAfterHours int `yaml:"staleAfterHours"`
		} `yaml:"backup"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, helmValues)), &values); err != nil {
		t.Fatal(err)
	}
	return values.Backup.StaleAfterHours
}

func composeAlerts(t *testing.T) map[string]alertRule {
	t.Helper()
	var doc ruleGroups
	if err := yaml.Unmarshal([]byte(readFile(t, composeRules)), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.byName(t)
}

// helmAlerts reads the chart's rules with every block rendered and the default
// values, without needing helm.
func helmAlerts(t *testing.T) map[string]alertRule {
	t.Helper()
	src := readFile(t, helmRules)
	src = regexp.MustCompile(`(?s)\{\{-? /\*.*?\*/ ?-?\}\}`).ReplaceAllString(src, "")
	src = regexp.MustCompile(`(?m)^[ \t]*\{\{-[^\n]*\}\}\n`).ReplaceAllString(src, "")
	src = strings.ReplaceAll(src, "{{ .Values.backup.staleAfterHours }}", strconv.Itoa(staleAfterHours(t)))
	// Prometheus's own templates, written so that helm leaves them alone.
	src = regexp.MustCompile(`\{\{ "(\{\{[^"]*\}\})" \}\}`).ReplaceAllString(src, "$1")
	src = strings.ReplaceAll(src, `{{ include "openidx.fullname" . }}`, "openidx")
	var doc struct {
		Spec ruleGroups `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatalf("%s: %v", helmRules, err)
	}
	return doc.Spec.byName(t)
}

var staleThreshold = regexp.MustCompile(`> (\d+) \* 3600$`)

func comparable(r alertRule) string {
	// The chart limits some rules to its own scrape jobs.
	expr := strings.ReplaceAll(r.Expr, `{job=~".*openidx.*"}`, "")
	expr = strings.Join(strings.Fields(expr), " ")
	// Kubernetes knows about a backup from its CronJob, the textfile metric
	// does not exist there: only the threshold can be the same.
	if r.Alert == "OpenIDXBackupStale" {
		if m := staleThreshold.FindStringSubmatch(expr); m != nil {
			expr = "older than " + m[1] + "h"
		}
	}
	duration := r.For
	if duration == "0m" {
		duration = ""
	}
	return fmt.Sprintf("expr=%q for=%q severity=%q", expr, duration, r.Labels["severity"])
}

func alertDrift(compose, helm map[string]alertRule, only []string) []string {
	var out []string
	for name, c := range compose {
		h, ok := helm[name]
		if !ok {
			out = append(out, name+": in the Compose rules, not in the chart")
		} else if comparable(c) != comparable(h) {
			out = append(out, fmt.Sprintf("%s: Compose has %s, the chart %s", name, comparable(c), comparable(h)))
		}
	}
	for name := range helm {
		if _, ok := compose[name]; !ok && !slices.Contains(only, name) {
			out = append(out, name+": in the chart, not in the Compose rules, and not listed as Kubernetes only")
		}
	}
	for _, name := range only {
		if _, ok := helm[name]; !ok {
			out = append(out, name+": listed as Kubernetes only, not in the chart")
		}
		if _, ok := compose[name]; ok {
			out = append(out, name+": listed as Kubernetes only, but in the Compose rules")
		}
	}
	sort.Strings(out)
	return out
}

func TestHelmAndComposeAlertsAgree(t *testing.T) {
	for _, d := range alertDrift(composeAlerts(t), helmAlerts(t), kubernetesOnly) {
		t.Error(d)
	}
}

func TestAlertDriftIsCaught(t *testing.T) {
	rule := func(name, expr, duration, severity string) alertRule {
		return alertRule{Alert: name, Expr: expr, For: duration, Labels: map[string]string{"severity": severity}}
	}
	set := func(rules ...alertRule) map[string]alertRule {
		out := map[string]alertRule{}
		for _, r := range rules {
			out[r.Alert] = r
		}
		return out
	}
	base := rule("A", "up == 0", "1m", "critical")
	stale := rule("OpenIDXBackupStale", "time() - x > 7 * 3600", "15m", "critical")
	k8s := rule("K", "kube > 0", "1m", "warning")

	same := set(
		rule("A", `up{job=~".*openidx.*"}  ==  0`, "1m", "critical"),
		rule("OpenIDXBackupStale", "time() - kube_x > 7 * 3600", "15m", "critical"),
		k8s,
	)
	if d := alertDrift(set(base, stale), same, []string{"K"}); len(d) != 0 {
		t.Errorf("sets that agree were refused: %v", d)
	}

	for what, helm := range map[string]map[string]alertRule{
		"threshold":        set(rule("A", "up == 1", "1m", "critical"), stale, k8s),
		"duration":         set(rule("A", "up == 0", "5m", "critical"), stale, k8s),
		"severity":         set(rule("A", "up == 0", "1m", "warning"), stale, k8s),
		"backup threshold": set(base, rule("OpenIDXBackupStale", "time() - kube_x > 26 * 3600", "15m", "critical"), k8s),
		"missing":          set(stale, k8s),
		"extra":            set(base, stale, k8s, rule("B", "up == 0", "1m", "critical")),
		"gone from chart":  set(base, stale),
	} {
		if d := alertDrift(set(base, stale), helm, []string{"K"}); len(d) != 1 {
			t.Errorf("%s: want one finding, got %v", what, d)
		}
	}
}

// There is no third rule set, and the monitoring stack loads the Compose one.
func TestOneAlertRuleSource(t *testing.T) {
	var found []string
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if ext := filepath.Ext(path); ext != ".yml" && ext != ".yaml" {
			return nil
		}
		if regexp.MustCompile(`(?m)^\s*- alert:`).MatchString(readFile(t, path)) {
			found = append(found, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The walk starts at "..", so this package's files come back through it.
	want := []string{"../docker/" + composeRules, helmRules}
	sort.Strings(found)
	if !slices.Equal(found, want) {
		t.Errorf("files with alert rules: %v, want %v", found, want)
	}

	for file, line := range map[string]string{
		"../monitoring/docker-compose.yml": "- ../docker/prometheus/alert_rules.yml:/etc/prometheus/alert_rules.yml:ro",
		"../monitoring/prometheus.yml":     "- alert_rules.yml",
	} {
		if !strings.Contains(readFile(t, file), line) {
			t.Errorf("%s does not load %s", file, composeRules)
		}
	}
}

// Every default backs up as often as the data-loss target says, and the alert
// fires after one missed run and before a second.
func TestBackupCadenceMeetsTheDataLossTarget(t *testing.T) {
	m := regexp.MustCompile(`\*\*RPO\*\* \(Recovery Point Objective\) \| (\d+) hours`).
		FindStringSubmatch(readFile(t, "../../docs/disaster-recovery.md"))
	if m == nil {
		t.Fatal("docs/disaster-recovery.md states no RPO in hours")
	}
	hours, _ := strconv.Atoi(m[1])
	cron := fmt.Sprintf("0 */%d * * *", hours)
	for file, want := range map[string]string{
		helmValues:                        `schedule: "` + cron + `"`,
		"docker-compose.prod.yml":         "BACKUP_SCHEDULE=${BACKUP_SCHEDULE:-" + cron + "}",
		".env.production":                 "\nBACKUP_SCHEDULE=" + cron + "\n",
		"../systemd/oidx-pg-backup.timer": fmt.Sprintf("\nOnCalendar=*-*-* 03/%d:17:00\n", hours),
	} {
		if !strings.Contains(readFile(t, file), want) {
			t.Errorf("%s: want %q", file, want)
		}
	}
	stale := staleAfterHours(t)
	if stale <= hours || stale >= 2*hours {
		t.Errorf("backup.staleAfterHours is %d, want more than %d and less than %d", stale, hours, 2*hours)
	}
	r := composeAlerts(t)["OpenIDXBackupStale"]
	if got := staleThreshold.FindStringSubmatch(r.Expr); got == nil || got[1] != strconv.Itoa(stale) {
		t.Errorf("OpenIDXBackupStale in %s is %q, the chart's staleAfterHours is %d", composeRules, r.Expr, stale)
	}
}
