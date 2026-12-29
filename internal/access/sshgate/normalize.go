package sshgate

import (
	"strconv"
	"strings"
	"unicode"
)

// command is one simple command of a line, in the readings rules are asked
// about.
type command struct {
	// strict is the command as written, quotes removed and spaces collapsed.
	strict string
	// forms are the further readings: without assignments and wrappers like
	// sudo, and with the base name of the command's path.
	forms []string
}

type parsed struct {
	commands []command
	// incomplete is a line the shell would continue on the next one: an open
	// quote, a trailing backslash or a trailing operator.
	incomplete bool
	// join is what goes between this line and the next when incomplete.
	join string
	// truncated is a line with more in it than is read: it is not judged by
	// the part that was.
	truncated bool
}

// maxDepth bounds sh -c inside sh -c and the like.
const maxDepth = 6

// maxCommands bounds what one line expands to, and maxWrappers how many
// commands like sudo stand in front of one another.
const (
	maxCommands = 256
	maxWrappers = 16
)

// word is one shell word after quote removal. redirect marks the target of a
// redirection, which is not part of the command.
type lexer struct {
	in         []rune
	pos        int
	commands   [][]string
	nested     []string // substitution bodies and the like, parsed again
	words      []string
	cur        strings.Builder
	has        bool // a word is open (it may be empty: '')
	redirect   bool // the next word is a redirection's target
	incomplete bool
	join       string
	truncated  bool
}

func (l *lexer) endWord() {
	if !l.has {
		return
	}
	w := l.cur.String()
	l.cur.Reset()
	l.has = false
	if l.redirect {
		l.redirect = false
		return
	}
	l.words = append(l.words, braces(w)...)
}

func (l *lexer) endCommand() {
	l.endWord()
	l.redirect = false
	if len(l.words) > 0 {
		if len(l.commands) < maxCommands {
			l.commands = append(l.commands, l.words)
		} else {
			l.truncated = true
		}
	}
	l.words = nil
}

// braces expands the simple {a,b,c} form, which would otherwise hide a command
// and its arguments in one word.
func braces(w string) []string {
	if len(w) < 3 || w[0] != '{' || w[len(w)-1] != '}' || !strings.Contains(w, ",") || strings.ContainsAny(w[1:len(w)-1], "{} ") {
		return []string{w}
	}
	return strings.Split(w[1:len(w)-1], ",")
}

func (l *lexer) peek(n int) rune {
	if l.pos+n < len(l.in) {
		return l.in[l.pos+n]
	}
	return 0
}

func (l *lexer) addRune(r rune) {
	l.cur.WriteRune(r)
	l.has = true
}

// substitution returns the body of $( ... ) or ` ... ` starting after the
// opener, and moves past the closer.
func (l *lexer) substitution(closer rune) string {
	start, depth := l.pos, 0
	var quote rune
	for l.pos < len(l.in) {
		r := l.in[l.pos]
		switch {
		case r == '\\' && quote != '\'':
			l.pos++
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == closer && depth == 0:
			body := string(l.in[start:l.pos])
			l.pos++
			return body
		case r == '\'' || r == '"':
			quote = r
		case r == '(':
			depth++
		case r == ')':
			depth--
		}
		l.pos++
	}
	l.incomplete, l.join = true, " "
	l.pos = len(l.in)
	return string(l.in[start:])
}

// ansiC decodes the body of $'...'.
func (l *lexer) ansiC() {
	for l.pos < len(l.in) {
		r := l.in[l.pos]
		l.pos++
		if r == '\'' {
			return
		}
		if r != '\\' || l.pos >= len(l.in) {
			l.addRune(r)
			continue
		}
		e := l.in[l.pos]
		l.pos++
		digits := func(base, max int) {
			start := l.pos
			for l.pos < len(l.in) && l.pos-start < max {
				if _, err := strconv.ParseUint(string(l.in[l.pos]), base, 8); err != nil {
					break
				}
				l.pos++
			}
			if n, err := strconv.ParseInt(string(l.in[start:l.pos]), base, 32); err == nil {
				l.addRune(rune(n))
			} else if l.pos > start { // past the largest code point
				l.addRune(unicode.ReplacementChar)
			}
		}
		switch {
		case e == 'x':
			digits(16, 2)
		case e == 'u':
			digits(16, 4)
		case e == 'U':
			digits(16, 8)
		case e >= '0' && e <= '7':
			l.pos--
			digits(8, 3)
		case e == 'n':
			l.addRune('\n')
		case e == 't':
			l.addRune('\t')
		default:
			l.addRune(e)
		}
	}
	l.incomplete, l.join = true, "\n"
}

// dollar handles what follows "$" outside single quotes.
func (l *lexer) dollar(quoted bool) {
	rest := string(l.in[l.pos:min(len(l.in), l.pos+6)])
	switch {
	case l.peek(0) == '(':
		l.pos++
		l.nested = append(l.nested, l.substitution(')'))
		l.has = true
	case !quoted && l.peek(0) == '\'':
		l.pos++
		l.has = true
		l.ansiC()
	case !quoted && l.peek(0) == '"': // $"..." reads as "..."
	case strings.HasPrefix(rest, "{IFS}"):
		l.pos += 5
		if !quoted {
			l.endWord()
		}
	case strings.HasPrefix(rest, "IFS") && !isNameRune(l.peek(3)):
		l.pos += 3
		if !quoted {
			l.endWord()
		}
	default:
		l.addRune('$')
	}
}

func isNameRune(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func (l *lexer) doubleQuoted() {
	l.has = true
	for l.pos < len(l.in) {
		r := l.in[l.pos]
		l.pos++
		switch r {
		case '"':
			return
		case '\\':
			n := l.peek(0)
			switch n {
			case '"', '\\', '$', '`':
				l.addRune(n)
				l.pos++
			case '\n':
				l.pos++
			default:
				l.addRune('\\')
			}
		case '`':
			l.nested = append(l.nested, l.substitution('`'))
		case '$':
			l.dollar(true)
		default:
			l.addRune(r)
		}
	}
	l.incomplete, l.join = true, "\n"
}

func (l *lexer) run() {
	trailingOp := false
	for l.pos < len(l.in) {
		r := l.in[l.pos]
		l.pos++
		if r != ' ' && r != '\t' && r != '#' && r != '\n' {
			trailingOp = false
		}
		switch r {
		case ' ', '\t', '\r':
			l.endWord()
		case '\'':
			l.has = true
			closed := false
			for l.pos < len(l.in) {
				q := l.in[l.pos]
				l.pos++
				if q == '\'' {
					closed = true
					break
				}
				l.addRune(q)
			}
			if !closed {
				l.incomplete, l.join = true, "\n"
			}
		case '"':
			l.doubleQuoted()
		case '\\':
			switch {
			case l.pos >= len(l.in):
				l.incomplete, l.join = true, ""
			case l.in[l.pos] == '\n':
				l.pos++
			default:
				l.addRune(l.in[l.pos])
				l.pos++
			}
		case '`':
			l.nested = append(l.nested, l.substitution('`'))
			l.has = true
		case '$':
			l.dollar(false)
		case '#':
			if l.has {
				l.addRune(r)
				continue
			}
			start := l.pos
			for l.pos < len(l.in) && l.in[l.pos] != '\n' {
				l.pos++
			}
			// zsh reads no comments at its prompt: what follows a separator
			// in one, or is substituted in it, runs there.
			comment := string(l.in[start:l.pos])
			if i := strings.IndexAny(comment, ";&|`"); i >= 0 {
				l.nested = append(l.nested, comment[i:])
			}
			if i := strings.Index(comment, "$("); i >= 0 {
				l.nested = append(l.nested, comment[i:])
			}
		case ';', '\n', '(', ')':
			l.endCommand()
		case '&':
			if l.peek(0) == '>' { // &> file
				l.endWord()
				continue
			}
			l.endCommand()
			if l.peek(0) == '&' {
				l.pos++
				trailingOp = true
			}
		case '|':
			l.endCommand()
			if l.peek(0) == '|' || l.peek(0) == '&' {
				l.pos++
			}
			trailingOp = true
		case '<', '>':
			// A file descriptor number before the operator is not a word.
			if l.has && strings.Trim(l.cur.String(), "0123456789") == "" {
				l.cur.Reset()
				l.has = false
			}
			l.endWord()
			for n := l.peek(0); n == '<' || n == '>' || n == '&' || n == '|'; n = l.peek(0) {
				l.pos++
			}
			if l.peek(0) == '(' { // process substitution
				l.pos++
				l.nested = append(l.nested, l.substitution(')'))
				continue
			}
			l.redirect = true
		default:
			l.addRune(r)
		}
	}
	l.endCommand()
	if trailingOp && !l.incomplete {
		l.incomplete, l.join = true, " "
	}
}

// parse reads a command line the way a POSIX shell would split it, far enough
// to name the commands in it.
func parse(line string) parsed {
	var out parsed
	l := &lexer{in: []rune(line)}
	l.run()
	out.incomplete, out.join, out.truncated = l.incomplete, l.join, l.truncated
	for _, words := range l.commands {
		out.addCommand(words, 0)
	}
	for _, body := range l.nested {
		out.addScript(body, 1)
	}
	return out
}

// addScript parses text another command runs: a substitution, sh -c, eval.
func (p *parsed) addScript(script string, depth int) {
	if depth > maxDepth || len(p.commands) >= maxCommands {
		p.truncated = p.truncated || strings.TrimSpace(script) != ""
		return
	}
	l := &lexer{in: []rune(script)}
	l.run()
	p.truncated = p.truncated || l.truncated
	for _, words := range l.commands {
		p.addCommand(words, depth)
	}
	for _, body := range l.nested {
		p.addScript(body, depth+1)
	}
}

var keywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "while": true, "until": true,
	"do": true, "done": true, "!": true, "{": true, "}": true, "coproc": true,
}

// wrapper is a command that runs the command given to it. options are the
// short options that take an argument, long the long ones, positional the
// arguments of its own that come before the command.
type wrapper struct {
	options    string
	long       map[string]bool
	positional int
}

func longOpts(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

var wrappers = map[string]wrapper{
	"sudo": {options: "ugCDhpRrTtU", long: longOpts("--user", "--group", "--host", "--prompt", "--role", "--type",
		"--chdir", "--chroot", "--close-from", "--command-timeout", "--other-user")},
	"doas":    {options: "uCa"},
	"pkexec":  {options: "u", long: longOpts("--user")},
	"env":     {options: "uCS", long: longOpts("--unset", "--chdir", "--split-string")},
	"nohup":   {},
	"command": {},
	"builtin": {},
	"exec":    {options: "a"},
	"time":    {options: "fo", long: longOpts("--format", "--output")},
	"nice":    {options: "n", long: longOpts("--adjustment")},
	"ionice":  {options: "cnp", long: longOpts("--class", "--classdata", "--pid")},
	"timeout": {options: "sk", long: longOpts("--signal", "--kill-after"), positional: 1},
	"stdbuf":  {options: "ioe", long: longOpts("--input", "--output", "--error")},
	"setsid":  {},
	"xargs":   {options: "adEILnPs", long: longOpts("--arg-file", "--delimiter", "--eof", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars")},
	"chroot":  {positional: 1},
	"busybox": {},
	"watch":   {options: "n", long: longOpts("--interval")},
	"flock":   {options: "wE", long: longOpts("--timeout", "--conflict-exit-code"), positional: 1},
	"strace":  {options: "eopsuaS"},
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "rbash": true}

func baseName(w string) string {
	if i := strings.LastIndexByte(w, '/'); i >= 0 && i < len(w)-1 {
		return w[i+1:]
	}
	return w
}

func isAssignment(w string) bool {
	i := strings.IndexByte(w, '=')
	if i <= 0 {
		return false
	}
	name := strings.TrimSuffix(w[:i], "+")
	for n, r := range name {
		if !isNameRune(r) || (n == 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return name != ""
}

// unwrap returns the words of the command a wrapper runs, or nil.
func unwrap(words []string) []string {
	w, ok := wrappers[baseName(words[0])]
	if !ok {
		return nil
	}
	i := 1
	for i < len(words) {
		a := words[i]
		if a == "--" {
			i++
			break
		}
		if isAssignment(a) {
			i++
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		i++
		if strings.HasPrefix(a, "--") {
			if w.long[a] {
				i++
			}
			continue
		}
		for n := 1; n < len(a); n++ {
			if strings.IndexByte(w.options, a[n]) >= 0 {
				if n == len(a)-1 {
					i++
				}
				break
			}
		}
	}
	i += w.positional
	if i >= len(words) {
		return nil
	}
	return words[i:]
}

// add records one command, its readings, and whatever it hands on to be run.
func (p *parsed) addCommand(words []string, depth int) {
	for len(words) > 0 && keywords[words[0]] {
		words = words[1:]
	}
	if len(words) == 0 {
		return
	}
	if len(p.commands) >= maxCommands {
		p.truncated = true
		return
	}
	c := command{strict: strings.Join(words, " ")}
	form := func(w []string) {
		if len(w) == 0 {
			return
		}
		c.forms = append(c.forms, strings.Join(w, " "))
		if b := baseName(w[0]); b != w[0] {
			c.forms = append(c.forms, strings.Join(append([]string{b}, w[1:]...), " "))
		}
	}
	form(words)
	rest := words
	for n := 0; ; n++ {
		if n == maxWrappers {
			p.truncated = true
			break
		}
		for len(rest) > 0 && (isAssignment(rest[0]) || keywords[rest[0]]) {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			break
		}
		form(rest)
		p.scripts(rest, depth)
		inner := unwrap(rest)
		if inner == nil {
			break
		}
		rest = inner
	}
	p.commands = append(p.commands, c)
}

// scripts finds the text a command runs: sh -c, su -c, eval, trap and
// find -exec.
func (p *parsed) scripts(words []string, depth int) {
	name := baseName(words[0])
	args := words[1:]
	switch {
	case shells[name]:
		// The script is the first argument that is no option, wherever -c
		// stands among them.
		script := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				i++
				if script && i < len(args) {
					p.addScript(args[i], depth+1)
				}
				return
			}
			if len(a) < 2 || (a[0] != '-' && a[0] != '+') {
				if script {
					p.addScript(a, depth+1)
				}
				return
			}
			if a == "--rcfile" || a == "--init-file" {
				i++
				continue
			}
			if a[0] == '-' && a[1] == '-' {
				continue
			}
			script = script || (a[0] == '-' && strings.ContainsRune(a, 'c'))
			if last := a[len(a)-1]; last == 'o' || last == 'O' {
				i++
			}
		}
	case name == "env":
		// env -S "cmd args" carries the command in one argument, and what
		// follows is added to it.
		for i, a := range args {
			script, ok := strings.CutPrefix(a, "--split-string=")
			after := i + 1
			if a == "--split-string" && after < len(args) {
				script, ok, after = args[after], true, after+1
			}
			if j := strings.IndexByte(a, 'S'); !ok && j > 0 && a[0] == '-' && a[1] != '-' {
				if script = a[j+1:]; script == "" && after < len(args) {
					script, after = args[after], after+1
				}
				ok = true
			}
			if ok {
				p.addScript(strings.Join(append([]string{script}, args[after:]...), " "), depth+1)
				return
			}
			if a == "" || a[0] != '-' && !isAssignment(a) {
				return
			}
		}
	case name == "su" || name == "runuser":
		for i, a := range args {
			if (a == "--command" || len(a) > 1 && a[0] == '-' && a[1] != '-' && a[len(a)-1] == 'c') && i+1 < len(args) {
				p.addScript(args[i+1], depth+1)
			}
			if s, ok := strings.CutPrefix(a, "--command="); ok {
				p.addScript(s, depth+1)
			}
		}
	case name == "eval":
		p.addScript(strings.Join(args, " "), depth+1)
	case name == "trap" && len(args) > 1:
		p.addScript(args[0], depth+1)
	case name == "find":
		for i := 0; i < len(args); i++ {
			if args[i] != "-exec" && args[i] != "-execdir" && args[i] != "-ok" && args[i] != "-okdir" {
				continue
			}
			j := i + 1
			for j < len(args) && args[j] != ";" && args[j] != "+" {
				j++
			}
			if j > i+1 {
				if depth < maxDepth {
					p.addCommand(args[i+1:j], depth+1)
				} else {
					p.truncated = true
				}
			}
			i = j
		}
	}
}

// rerunsHistory reports whether the shell would replace part of the line with
// an earlier one ("!!", "!sh", "^old^new"), or fc runs an earlier one: what
// would run is not on the screen.
func rerunsHistory(line string) bool {
	if strings.HasPrefix(line, "^") {
		return true
	}
	in := []rune(line)
	single, double := false, false
	for i := 0; i < len(in); i++ {
		switch r := in[i]; {
		case single:
			single = r != '\''
		case r == '\\':
			i++
		case r == '\'' && !double:
			single = true
		case r == '"':
			double = !double
		case r == '!':
			if i+1 == len(in) || strings.ContainsRune(" \t\r\n=", in[i+1]) || double && in[i+1] == '"' {
				continue
			}
			rest := string(in[i:])
			if i > 0 && (in[i-1] == '$' || in[i-1] == '[' && strings.Contains(rest, "]") ||
				in[i-1] == '{' && i > 1 && in[i-2] == '$' && strings.Contains(rest, "}")) {
				continue
			}
			return true
		}
	}
	for _, c := range parse(line).commands {
		for _, form := range c.forms {
			words := strings.Fields(form)
			if len(words) == 0 || words[0] != "fc" {
				continue
			}
			if len(words) == 1 || words[1][0] != '-' || !strings.Contains(words[1], "l") {
				return true
			}
		}
	}
	return false
}
