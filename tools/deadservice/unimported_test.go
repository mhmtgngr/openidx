package main

import (
	"os/exec"
	"sort"
	"strings"
	"testing"
)

const modulePath = "github.com/openidx/openidx/"

// notInABinary is every package that no program under cmd/ imports, and why it
// stays. The analysis in this directory loads the packages the programs import,
// so it cannot see one that none of them does: thirteen such packages, most
// with passing tests, had collected here (#964).
var notInABinary = map[string]string{
	"internal/common/testsupport":         "helpers for tests",
	"internal/common/testutil":            "helpers for tests",
	"internal/access/sshgate/sshgatetest": "a real SSH server and terminal for the tests of two packages",
	"internal/access/dbproxy":             "a PostgreSQL session broker, written and tested, that no service starts; the maintainer decides whether to wire it or delete it",
	"internal/governance/ticket":          "ServiceNow and Jira ticket checks for privileged approvals, written and tested, that nothing calls; the maintainer decides whether to wire it or delete it",
}

func goList(t *testing.T, args ...string) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v", args, err)
	}
	set := map[string]bool{}
	for _, l := range strings.Fields(string(out)) {
		if p, ok := strings.CutPrefix(l, modulePath); ok {
			set[p] = true
		}
	}
	return set
}

// unimported returns the packages missing from both sets, and the entries of
// the register that a program imports now or that no longer exist.
func unimported(all, live map[string]bool, register map[string]string) (dead, stale []string) {
	for p := range all {
		if _, known := register[p]; !live[p] && !known {
			dead = append(dead, p)
		}
	}
	for p := range register {
		if live[p] || !all[p] {
			stale = append(stale, p)
		}
	}
	sort.Strings(dead)
	sort.Strings(stale)
	return dead, stale
}

func TestTheUnimportedRule(t *testing.T) {
	set := func(ps ...string) map[string]bool {
		m := map[string]bool{}
		for _, p := range ps {
			m[p] = true
		}
		return m
	}
	dead, stale := unimported(set("a", "b", "c", "d"), set("a", "d"), map[string]string{"c": "", "d": "", "gone": ""})
	if strings.Join(dead, ",") != "b" || strings.Join(stale, ",") != "d,gone" {
		t.Errorf("dead %v, stale %v; want [b] and [d gone]", dead, stale)
	}
}

func TestEveryPackageIsImportedByAProgram(t *testing.T) {
	all := goList(t, "-f", "{{if .GoFiles}}{{.ImportPath}}{{end}}", "./internal/...")
	live := goList(t, "-deps", "./cmd/...")
	if len(all) < 50 || len(live) < 50 {
		t.Fatalf("go list named %d packages and %d imported ones; it is not seeing the tree", len(all), len(live))
	}
	dead, stale := unimported(all, live, notInABinary)
	for _, p := range dead {
		t.Errorf("%s is imported by no program under cmd/: wire it, delete it, or say in notInABinary why it stays", p)
	}
	for _, p := range stale {
		t.Errorf("%s is in notInABinary, but a program imports it or it is gone: remove the entry", p)
	}
}
