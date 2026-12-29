package sshgate

import (
	"strings"
	"testing"
)

func denyRules(t *testing.T, action Action) *Policy {
	t.Helper()
	p, err := NewPolicy([]Rule{
		{ID: "1", Name: "rm root", MatchType: MatchRegex, Pattern: `^rm\s+(-\S+\s+)*-\S*[rf]\S*\s+/`, Action: action, Priority: 10},
		{ID: "2", Name: "shutdown", MatchType: MatchPrefix, Pattern: "shutdown", Action: action, Priority: 20},
		{ID: "3", Name: "shadow", MatchType: MatchRegex, Pattern: `/etc/shadow`, Action: action, Priority: 30},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandsThatAreCaught(t *testing.T) {
	p := denyRules(t, ActionBlock)
	for _, line := range []string{
		"rm -rf /", "  rm   -rf   / ", `r''m -rf /`, `"rm" -rf /`, `r\m -rf /`, `\rm -rf /`, `$'\x72\x6d' -rf /`, `echo $'\UFFFFFFFF'; rm -rf /`,
		`rm "-rf" '/'`, "/bin/rm -rf /", "sudo rm -rf /", "sudo -u root rm -rf /", "sudo -E -- rm -rf /",
		"doas rm -rf /", "env X=1 rm -rf /", "env -i PATH=/bin rm -rf /", "env -S 'rm -rf /'", "nohup rm -rf / &",
		"time rm -rf /", "command rm -rf /", "exec rm -rf /", "nice -n 5 rm -rf /", "timeout -s KILL 5 rm -rf /",
		"X=1 Y=2 rm -rf /", "sudo nohup env A=b rm -rf /", "ls; rm -rf /", "ls && rm -rf /", "false || rm -rf /",
		"echo y | rm -rf /", "sleep 1 & rm -rf /", "echo $(rm -rf /)", "echo \"$(rm -rf /)\"", "echo `rm -rf /`",
		"(rm -rf /)", "{ rm -rf /; }", "if true; then rm -rf /; fi", "for i in 1; do rm -rf /; done",
		"sh -c 'rm -rf /'", `bash -lc "rm -rf /"`, `sudo sh -c 'echo; rm -rf /'`, "eval 'rm -rf /'", "eval rm -rf /",
		`su root -c "rm -rf /"`, "find / -maxdepth 0 -exec rm -rf / ;", "echo / | xargs -n 1 rm -rf /",
		"rm${IFS}-rf${IFS}/", "{rm,-rf,/}", "2>/dev/null rm -rf /", ">x rm -rf /", "rm -rf />log",
		"shutdown -h now", "sudo /sbin/shutdown now", "ls\nshutdown", "cat /etc/shadow", `cat /etc/sha""dow`,
		"cat </etc/shadow", `bash -c "bash -c 'shutdown now'"`,
		// The option order, and scripts handed over in pieces.
		"bash -c -e 'shutdown now'", "bash -c -- 'shutdown now'", "bash -o pipefail -c 'shutdown now'",
		"env -S'rm -rf /'", "env -S 'rm -rf' /", "env -i -vS 'rm -rf /'", "env --split-string='rm -rf /'",
		"su - -lc 'shutdown now'", "pkexec shutdown now",
		// zsh reads no comments at its prompt.
		"true # x; shutdown now", "ls # $(shutdown now)",
	} {
		if res := p.Check(line); res.Action != ActionBlock {
			t.Errorf("%q passed", line)
		}
	}
}

func TestCommandsThatPass(t *testing.T) {
	p := denyRules(t, ActionBlock)
	for _, line := range []string{
		"", "ls -la", "rm file.txt", "echo shutdown", "shutdownx", "man shutdown", "grep -r foo /etc",
		"# shutdown", "ls # shutdown", "cat /etc/hosts", "echo 'a;b'", "sudo ls", "printf 'x && y'",
	} {
		if res := p.Check(line); res.Action != "" {
			t.Errorf("%q matched %s", line, res.Rule.Name)
		}
	}
}

// What the rules do not see, as THREAT-MODEL.md lists it. A change that starts
// catching one of these should move it to the list above.
func TestWhatTextMatchingDoesNotSee(t *testing.T) {
	p := denyRules(t, ActionBlock)
	for _, line := range []string{
		"./cleanup.sh", "python3 -c 'import os; os.system(\"shut\" + \"down\")'",
		"echo cm0gLXJmIC8= | base64 -d | sh", "a=shut; ${a}down now", "x=rm; $x -rf /",
		"perl cleanup.pl", "/sbin/shut*wn now",
	} {
		if res := p.Check(line); res.Action != "" {
			t.Errorf("%q matched %s: it is listed as not caught", line, res.Rule.Name)
		}
	}
}

func TestAnAllowList(t *testing.T) {
	p, err := NewPolicy([]Rule{
		{ID: "z", Name: "everything else", MatchType: MatchRegex, Pattern: `.*`, Action: ActionBlock, Priority: 1000},
		{ID: "a", Name: "ls", MatchType: MatchPrefix, Pattern: "ls", Action: ActionAllow, Priority: 1},
		{ID: "b", Name: "status", MatchType: MatchRegex, Pattern: `^systemctl status [\w.-]+$`, Action: ActionAllow, Priority: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"ls", "ls -la /tmp", "systemctl status nginx", "ls; ls -a", "ls | ls"} {
		if res := p.Check(line); strictness(res.Action) != 0 {
			t.Errorf("allowed command %q got %s (%s)", line, res.Action, res.Command)
		}
	}
	for _, line := range []string{
		"cat x", "lsblk", "sudo ls", "/tmp/ls", "ls; cat x", "ls $(cat x)", "PATH=/tmp ls", "env ls", "sh -c ls",
	} {
		if res := p.Check(line); res.Action != ActionBlock {
			t.Errorf("%q passed an allow-list", line)
		}
	}
}

func TestPriorityAndStrictness(t *testing.T) {
	p, err := NewPolicy([]Rule{
		{ID: "1", MatchType: MatchPrefix, Pattern: "systemctl restart nginx", Action: ActionAllow, Priority: 1},
		{ID: "2", MatchType: MatchPrefix, Pattern: "systemctl", Action: ActionApproval, Priority: 2},
		{ID: "3", MatchType: MatchPrefix, Pattern: "id", Action: ActionAlert, Priority: 3},
		{ID: "4", MatchType: MatchPrefix, Pattern: "reboot", Action: ActionBlock, Priority: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string]Action{
		"systemctl restart nginx":      ActionAllow,
		"systemctl stop nginx":         ActionApproval,
		"id":                           ActionAlert,
		"id; systemctl stop x":         ActionApproval,
		"id; systemctl stop x; reboot": ActionBlock,
		"ls":                           "",
	} {
		if got := p.Check(line).Action; got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

func TestARuleThatCannotBeRead(t *testing.T) {
	ok := Rule{ID: "1", MatchType: MatchPrefix, Pattern: "rm", Action: ActionBlock}
	if err := CompileRule(ok); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]Rule{
		"bad regex":   {MatchType: MatchRegex, Pattern: "(", Action: ActionBlock},
		"empty":       {MatchType: MatchPrefix, Pattern: " ", Action: ActionBlock},
		"too long":    {MatchType: MatchPrefix, Pattern: string(make([]byte, MaxPatternLen+1)), Action: ActionBlock},
		"bad action":  {MatchType: MatchPrefix, Pattern: "rm", Action: "ignore"},
		"bad type":    {MatchType: "glob", Pattern: "rm", Action: ActionBlock},
		"empty types": {Pattern: "rm", Action: ActionBlock},
	} {
		if CompileRule(r) == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := NewPolicy([]Rule{ok, r}); err == nil {
			t.Errorf("%s: a policy was built without it", name)
		}
	}
}

func TestContinuedLines(t *testing.T) {
	for line, join := range map[string]string{`r\`: "", `echo "a`: "\n", "echo 'a": "\n", "true &&": " ", "ls |": " "} {
		p := parse(line)
		if !p.incomplete || p.join != join {
			t.Errorf("%q: incomplete=%v join=%q, want join %q", line, p.incomplete, p.join, join)
		}
	}
	for _, line := range []string{"ls", `echo "a"`, "a; b", "sleep 1 &"} {
		if parse(line).incomplete {
			t.Errorf("%q read as continued", line)
		}
	}
}

func TestSecretsAreMasked(t *testing.T) {
	for cmd, secret := range map[string]string{
		"mysql -u root -phunter2secret db":                 "hunter2secret",
		"PGPASSWORD=hunter2secret psql":                    "hunter2secret",
		"curl -H 'Authorization: Bearer hunter' x":         "hunter",
		"curl -u admin:hunter2secret https://example.com":  "hunter2secret",
		"git clone https://me:hunter2secret@example.com/r": "hunter2secret",
		"login --password 'two words here'":                "two words",
		"sshpass -p hunter2secret ssh host":                "hunter2secret",
		"echo hunter2secret | sudo -S id":                  "hunter2secret",
		"export API_TOKEN=hunter":                          "hunter",
	} {
		got := MaskSecrets(cmd)
		if got == cmd || contains(got, secret) {
			t.Errorf("%q masked as %q", cmd, got)
		}
	}
	if got := MaskSecrets("ls -la /var/log"); got != "ls -la /var/log" {
		t.Errorf("a command with no secret was changed: %q", got)
	}
}

// An approval releases the whole line, so a line that cannot be shown in full
// cannot be approved, and masking does not hide what would run.
func TestWhatAnApproverIsShown(t *testing.T) {
	if !reviewable("systemctl stop x; echo done") || reviewable("") || reviewable("x "+string(make([]byte, maskedCommandMax))) {
		t.Error("reviewable is wrong")
	}
	if got := MaskSecrets("password=$(rm -rf /tmp/x) reboot"); !contains(got, "rm -rf") {
		t.Errorf("a substitution was hidden: %q", got)
	}
	for _, cmd := range []string{"PASS= reboot now", "pass=<(reboot)", "token=x>reboot"} {
		if got := MaskSecrets(cmd); !contains(got, "reboot") {
			t.Errorf("%q hides what runs: %q", cmd, got)
		}
	}
	for _, line := range []string{"rm \u202egnp.x", "ls \u200b; x", "ls \x1b[8m; x"} {
		if reviewable(line) {
			t.Errorf("%q can be approved, and does not show as it runs", line)
		}
	}
}

// A line with more in it than is read is refused, not judged by its start.
func TestALineTooDeepOrTooLongToRead(t *testing.T) {
	p := denyRules(t, ActionAlert)
	for name, line := range map[string]string{
		"many commands":      strings.Repeat("true;", maxCommands) + "shutdown now",
		"deep substitution":  strings.Repeat("$(", maxDepth+2) + "shutdown now" + strings.Repeat(")", maxDepth+2),
		"many in a script":   "sh -c '" + strings.Repeat("true;", maxCommands) + "shutdown now'",
		"wrappers":           strings.Repeat("nohup ", maxWrappers+1) + "shutdown now",
		"longer than a line": strings.Repeat("x", MaxLineLen+1),
	} {
		if res := p.Check(line); res.Action != ActionBlock {
			t.Errorf("%s: %q", name, res.Action)
		}
	}
	if res := p.Check(strings.Repeat("true;", 100) + "echo $(echo $(echo x))"); res.Action != "" {
		t.Errorf("a line within the bounds got %q", res.Action)
	}
}

func TestLinesThatRunAnEarlierOne(t *testing.T) {
	for _, line := range []string{"!!", "!sh", "sudo !!", "echo x; !-2", "!!:1-2", "^echo ^^", `echo "!sh"`, "fc", "fc -s echo=", "sudo x; fc -e - 3"} {
		if !rerunsHistory(line) {
			t.Errorf("%q", line)
		}
	}
	for _, line := range []string{
		"ls", "echo 'a!b'", `echo a\!b`, `echo "hi!"`, "echo hi!", "wait $!", "[ ! -f x ]", "ls [!a]*", "echo ${!x}", "test a != b", "fc -l", "fc -ln 1", "! true",
	} {
		if rerunsHistory(line) {
			t.Errorf("%q read as history", line)
		}
	}
}
