package sshgate

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Action is what a matching rule does with a command.
type Action string

// The rule actions. Allow exists so that an allow-list can be written: allow
// rules first, then one block rule that matches everything.
const (
	ActionBlock    Action = "block"
	ActionAlert    Action = "alert"
	ActionApproval Action = "require_approval"
	ActionAllow    Action = "allow"
)

// The ways a rule's pattern is read.
const (
	MatchPrefix = "prefix"
	MatchRegex  = "regex"
)

// Bounds of a rule set. RE2 runs in time linear in the input, so a pattern
// cannot stall a session; these keep the input and the number of patterns
// small as well.
const (
	MaxPatternLen = 300
	MaxRules      = 200
	// MaxLineLen is the longest command line that is judged; a longer one is
	// blocked while rules apply.
	MaxLineLen = 8 << 10
)

// Rule is one command rule that applies to a session.
type Rule struct {
	ID        string
	Name      string
	MatchType string
	Pattern   string
	Action    Action
	Priority  int
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
	// catchAll is a rule that matches any text, the "block everything else"
	// end of an allow-list. It is asked only about the command itself.
	catchAll bool
}

// Policy is a compiled, ordered rule set.
type Policy struct{ rules []compiledRule }

// catchAllProbe is text no sensible rule names: a rule that matches it matches
// everything.
const catchAllProbe = "zq7-probe-9xv"

// CompileRule checks one rule's match type, pattern and action.
func CompileRule(r Rule) error {
	_, err := compileRule(r)
	return err
}

func compileRule(r Rule) (compiledRule, error) {
	c := compiledRule{Rule: r}
	switch r.Action {
	case ActionBlock, ActionAlert, ActionApproval, ActionAllow:
	default:
		return c, fmt.Errorf("action must be block, alert, require_approval or allow")
	}
	if strings.TrimSpace(r.Pattern) == "" {
		return c, errors.New("the pattern is empty")
	}
	if len(r.Pattern) > MaxPatternLen {
		return c, fmt.Errorf("the pattern is longer than %d characters", MaxPatternLen)
	}
	switch r.MatchType {
	case MatchPrefix:
	case MatchRegex:
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return c, fmt.Errorf("the pattern does not compile: %v", err)
		}
		c.re = re
		c.catchAll = re.MatchString(catchAllProbe)
	default:
		return c, errors.New("match_type must be prefix or regex")
	}
	return c, nil
}

// NewPolicy compiles the rules and orders them by priority (the lowest number
// first), then by ID. A rule that does not compile fails the whole set: a
// policy with a rule silently missing is not the policy that was written.
func NewPolicy(rules []Rule) (*Policy, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("more than %d command rules apply", MaxRules)
	}
	p := &Policy{rules: make([]compiledRule, 0, len(rules))}
	for _, r := range rules {
		c, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		p.rules = append(p.rules, c)
	}
	sort.SliceStable(p.rules, func(i, j int) bool {
		if p.rules[i].Priority != p.rules[j].Priority {
			return p.rules[i].Priority < p.rules[j].Priority
		}
		return p.rules[i].ID < p.rules[j].ID
	})
	return p, nil
}

// Empty reports whether no rule applies.
func (p *Policy) Empty() bool { return p == nil || len(p.rules) == 0 }

func (c *compiledRule) matches(s string) bool {
	if c.re != nil {
		return c.re.MatchString(s)
	}
	if !strings.HasPrefix(s, c.Pattern) {
		return false
	}
	// A prefix that ends in a letter, a digit, "_" or "-" ends at a word:
	// "rm" is not the start of "rmdir".
	last, _ := utf8.DecodeLastRuneInString(c.Pattern)
	if !unicode.IsLetter(last) && !unicode.IsDigit(last) && last != '_' && last != '-' {
		return true
	}
	rest := s[len(c.Pattern):]
	return rest == "" || rest[0] == ' '
}

// Result is what the rules say about a command line. A zero Result is "no rule
// matched", which passes.
type Result struct {
	Action Action
	Rule   Rule
	// Command is the part of the line the rule matched.
	Command string
}

func strictness(a Action) int {
	switch a {
	case ActionBlock:
		return 3
	case ActionApproval:
		return 2
	case ActionAlert:
		return 1
	}
	return 0
}

func (r *Result) keepStricter(o Result) {
	if strictness(o.Action) > strictness(r.Action) || (r.Action == "" && o.Action != "") {
		*r = o
	}
}

// first is the first rule, in order, that matches one command. Allow rules are
// asked only about the command as written (strict): an allow-list must not let
// "sudo cat" or "/tmp/x/ls" through because "cat" or "ls" is allowed. Every
// other rule is asked about every reading of it.
func (p *Policy) first(cmd command, skipCatchAll bool) Result {
	for i := range p.rules {
		r := &p.rules[i]
		if skipCatchAll && r.catchAll {
			continue
		}
		if r.matches(cmd.strict) {
			return Result{Action: r.Action, Rule: r.Rule, Command: cmd.strict}
		}
		if r.Action == ActionAllow {
			continue
		}
		for _, form := range cmd.forms {
			if r.matches(form) {
				return Result{Action: r.Action, Rule: r.Rule, Command: cmd.strict}
			}
		}
	}
	return Result{}
}

// Check judges one command line: every command in it (chained, piped,
// substituted, handed to sh -c or eval) and the line as written. The strictest
// answer wins.
func (p *Policy) Check(line string) Result { return p.evaluate(line, nil) }

// evaluate judges line as the command line, and each of also as text that may
// hold it (a screen row with its prompt, say). The catch-all rules of an
// allow-list are asked only about line itself.
func (p *Policy) evaluate(line string, also []string) Result {
	var res Result
	if p.Empty() {
		return res
	}
	if len(line) > MaxLineLen {
		return Result{Action: ActionBlock, Rule: Rule{Name: "line too long"}}
	}
	parsed := parse(line)
	if parsed.truncated {
		return Result{Action: ActionBlock, Rule: Rule{Name: "line too complex"}}
	}
	for _, cmd := range parsed.commands {
		res.keepStricter(p.first(cmd, false))
	}
	raw := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && len(s) <= MaxLineLen {
			res.keepStricter(p.first(command{strict: s}, true))
		}
	}
	raw(line)
	for _, a := range also {
		if a == line || len(a) > MaxLineLen {
			continue
		}
		for _, cmd := range parse(a).commands {
			res.keepStricter(p.first(cmd, true))
		}
		raw(a)
	}
	return res
}
