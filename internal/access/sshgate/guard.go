package sshgate

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Outcome is what became of a command a rule matched.
const (
	OutcomeBlocked   = "blocked"
	OutcomeAlerted   = "alerted"
	OutcomeApproved  = "approved"
	OutcomeDenied    = "denied" // denied or not decided in time
	OutcomeCancelled = "cancelled"
)

// Match is a command a rule matched. Command is the part the rule matched and
// Line the whole command line, which is what an approval releases; both are
// masked, and empty for input the terminal did not echo.
type Match struct {
	Action  Action
	Rule    Rule
	Command string
	Line    string
	Outcome string
}

// newMatch is a result as it is reported and shown to an approver.
func newMatch(res Result, line string) Match {
	return Match{Action: res.Action, Rule: res.Rule, Command: MaskSecrets(res.Command), Line: MaskSecrets(line)}
}

// reviewable reports whether an approver can be shown the whole line: an
// approval of a line seen in part, or with characters that do not show or that
// reorder the text around them, would release what was not seen.
func reviewable(line string) bool {
	return line != "" && len(maskSecrets(line)) <= maskedCommandMax && strings.IndexFunc(line, func(r rune) bool {
		return r != '\n' && r != '\t' && !unicode.IsPrint(r)
	}) < 0
}

// Control is what a guard asks of the service around it.
type Control interface {
	// Policy is the rules that apply now. An error blocks: a session under
	// rules that cannot be read does not run unchecked.
	Policy(ctx context.Context) (*Policy, error)
	// Approve waits for someone to decide the command and returns true only
	// when it was approved. It returns when ctx ends.
	Approve(ctx context.Context, m Match) bool
	// Report records a matched command. It must not block for long.
	Report(m Match)
}

// Guard sits between a person's keystrokes and a shell. It passes keys through
// as they are typed, holds every Enter until the command line has been judged,
// and reads the target's output to know what that line is.
type Guard struct {
	control Control
	target  io.Writer
	notify  func(string)

	// settle is how long the output must be quiet before the line is read,
	// and maxWait how long that is waited for.
	settle, maxWait time.Duration

	mu       sync.Mutex
	term     *Term
	outSeq   uint64
	lastOut  time.Time
	sentAt   time.Time
	sentSeq  uint64
	rtt      time.Duration
	held     []byte // the start of a sequence split across two reads
	activity chan struct{}

	// The line being typed. Only the goroutine in Run touches these.
	typed   []byte
	simple  bool // typed is exactly what was typed: no editing keys
	sent    bool // something was sent since the last Enter
	marked  bool
	mark    Pos
	clears  int
	feeds   int
	prompt  string
	pending string // the earlier lines of a continued command
	// pendingPrompt is the prompt the continued command began at.
	pendingPrompt string
	// prefilled is a line the shell put there itself, before anything was
	// typed: what was typed is not all of it.
	prefilled bool
	// ran is a key that may have run the line, judged and sent; ranFeeds and
	// ranNext are for finding out whether it did.
	ran      bool
	ranFeeds int
	ranNext  string
	// tail is where typed goes on after a Ctrl-D, which may have run what was
	// before it without a trace on the screen.
	tail     int
	lastByte byte
	// altKeys is set while keys sent to a full-screen program may have closed
	// it, and closed once it has: the shell may then hold keys it has not shown.
	altKeys, closed bool
}

// NewGuard returns a guard writing permitted input to target and its own
// messages to notify.
func NewGuard(control Control, target io.Writer, notify func(string)) *Guard {
	return &Guard{
		control: control, target: target, notify: notify,
		settle: 120 * time.Millisecond, maxWait: 2 * time.Second,
		term: NewTerm(80, 24), activity: make(chan struct{}, 1), simple: true,
	}
}

// Resize follows the target pty's size.
func (g *Guard) Resize(cols, rows int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.term.Resize(cols, rows)
}

var (
	pasteOn    = []byte("\x1b[?2004h")
	pasteStart = []byte("\x1b[200~")
	pasteEnd   = []byte("\x1b[201~")
)

// Output reads the target's output and returns what to show the person. The
// target's request for bracketed paste is taken out: a client that brackets a
// paste would have the shell read the keys that clear a blocked line as text.
func (g *Guard) Output(p []byte) []byte {
	g.mu.Lock()
	data := append(g.held, p...)
	g.held = nil
	data = bytes.ReplaceAll(data, pasteOn, nil)
	if i := bytes.LastIndexByte(data, 0x1b); i >= 0 && len(data)-i < len(pasteOn) && bytes.HasPrefix(pasteOn, data[i:]) {
		g.held = append([]byte(nil), data[i:]...)
		data = data[:i]
	}
	_, _ = g.term.Write(data)
	g.outSeq++
	g.lastOut = time.Now()
	if g.outSeq == g.sentSeq+1 && !g.sentAt.IsZero() {
		g.rtt = g.lastOut.Sub(g.sentAt)
	}
	g.mu.Unlock()
	select {
	case g.activity <- struct{}{}:
	default:
	}
	return data
}

// waitEcho waits, for at most maxWait, for the output to settle: for something
// to have arrived since the last keys were sent, and then for quiet. It reports
// whether anything did.
func (g *Guard) waitEcho(ctx context.Context, maxWait time.Duration) bool {
	start := time.Now()
	for time.Since(start) < maxWait {
		echoed, settled, left := g.echoState(maxWait)
		if settled {
			return echoed
		}
		select {
		case <-ctx.Done():
			return false
		case <-g.activity:
		case <-time.After(max(5*time.Millisecond, min(left, 25*time.Millisecond))):
		}
	}
	echoed, _, _ := g.echoState(maxWait)
	return echoed
}

// echoState reports whether output has arrived since the last keys were sent,
// whether it has settled, and how much quiet is still missing.
func (g *Guard) echoState(maxWait time.Duration) (echoed, settled bool, left time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	echoed = g.outSeq > g.sentSeq
	since := g.lastOut
	if g.sentAt.After(since) {
		since = g.sentAt
	}
	left = max(g.settle, min(2*g.rtt, maxWait/2)) - time.Since(since)
	return echoed, (echoed || g.sentAt.IsZero()) && left <= 0, left
}

func (g *Guard) send(p []byte) error {
	g.mu.Lock()
	g.sentAt, g.sentSeq = time.Now(), g.outSeq
	g.mu.Unlock()
	_, err := g.target.Write(p)
	return err
}

func (g *Guard) reset() {
	g.typed, g.simple, g.sent, g.marked, g.prefilled, g.ran, g.tail = g.typed[:0], true, false, false, false, false, 0
	g.closed = false
}

// takeMark notes where the line begins, before its first key is sent.
func (g *Guard) takeMark(ctx context.Context) {
	g.waitEcho(ctx, 500*time.Millisecond)
	if g.closed && g.waitPrompt(ctx) {
		g.waitEcho(ctx, 500*time.Millisecond)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.mark, g.marked = g.term.Cursor(), true
	g.clears, g.feeds = g.term.Clears(), g.term.Feeds()
	before := g.term.Before(g.mark)
	if g.prefilled {
		return
	}
	if text, ok := strings.CutPrefix(before, g.prompt); ok && strings.TrimSpace(g.prompt) != "" && strings.TrimSpace(text) != "" {
		g.prefilled = true
		return
	}
	g.prompt = before
}

// waitPrompt waits, for at most maxWait, until the cursor's line shows
// more than what was typed on it, and reports whether it does. A shell can take
// its time to draw the prompt after a full-screen program has closed, and the
// terminal echoes what is typed meanwhile.
func (g *Guard) waitPrompt(ctx context.Context) bool {
	for start := time.Now(); ; {
		g.mu.Lock()
		shown := strings.TrimSpace(g.term.CursorLine())
		g.mu.Unlock()
		bare := shown == "" || shown == strings.TrimSpace(string(g.typed))
		if !bare || time.Since(start) >= g.maxWait {
			return !bare
		}
		select {
		case <-ctx.Done():
			return false
		case <-g.activity:
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// ranLine finds out whether the last key of runKey ran the line.
func (g *Guard) ranLine(ctx context.Context) {
	if !g.ran {
		return
	}
	g.waitEcho(ctx, 500*time.Millisecond)
	g.ran = false
	g.mu.Lock()
	feeds := g.term.Feeds()
	g.mu.Unlock()
	if feeds > g.ranFeeds {
		g.pending = g.ranNext
		g.reset()
	}
}

const esc = 0x1b

// enterKey reports the keys that run the line in every shell.
func enterKey(b byte) bool { return b == '\r' || b == '\n' || b == 0x0f } // Ctrl-O too

// runKey reports the keys that run the line, or part of it, in some shells and
// editing modes and do something else in others. The line is judged before one
// is sent, and stays the line being typed unless the key turns out to run it.
func (g *Guard) runKey(b byte) bool {
	switch b {
	// After Escape, in readline and zsh: accept the line, comment it out or
	// in, name a command to run on it, expand its substitutions.
	case '\r', '\n', 0x0f, 'a', 'A', '#', 'x', 0x05:
		return g.lastByte == esc
	case 0x04:
		// Ctrl-D hands over an unfinished line where the terminal does the
		// editing.
		return g.sent && g.atEnd()
	case '\t':
		// zsh runs a substitution to complete it.
		return bytes.Contains(g.typed, []byte("$(")) || bytes.IndexByte(g.typed, '`') >= 0
	}
	return false
}

func (g *Guard) atEnd() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.term.AtEnd()
}

// Run passes input to the target until input closes or ctx ends.
func (g *Guard) Run(ctx context.Context, input <-chan []byte) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case chunk, ok := <-input:
			if !ok {
				return nil
			}
			if err := g.handle(ctx, chunk, input); err != nil {
				return err
			}
		}
	}
}

func (g *Guard) altScreen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.term.Alt()
}

func (g *Guard) handle(ctx context.Context, chunk []byte, input <-chan []byte) error {
	// A full-screen program has the keys; there is no command line to judge.
	if g.altScreen() {
		g.reset()
		g.pending = ""
		rest, err := g.fullScreen(ctx, chunk)
		if err != nil || rest == nil {
			return err
		}
		chunk = rest
	} else if g.altKeys {
		g.altKeys, g.closed = false, true
	}
	chunk = bytes.ReplaceAll(bytes.ReplaceAll(chunk, pasteStart, nil), pasteEnd, nil)
	start := 0
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		if !enterKey(b) {
			// Whether it is one of the others depends on the keys before it.
			last := g.lastByte
			if i > start {
				last = chunk[i-1]
			}
			if b != 0x04 && b != '\t' && !(last == esc && bytes.IndexByte([]byte{'a', 'A', '#', 'x', 0x05}, b) >= 0) {
				continue
			}
		}
		if err := g.forward(ctx, chunk[start:i]); err != nil {
			return err
		}
		start = i
		if !enterKey(b) && !g.runKey(b) {
			continue
		}
		passed, err := g.enter(ctx, b, input)
		if err != nil || !passed {
			// The rest of a paste depended on the line that did not run.
			return err
		}
		if b == '\r' && i+1 < len(chunk) && chunk[i+1] == '\n' {
			i++
		}
		start = i + 1
		if g.altScreen() {
			rest, err := g.fullScreen(ctx, chunk[start:])
			if err != nil || rest == nil {
				return err
			}
			return g.handle(ctx, rest, input)
		}
	}
	return g.forward(ctx, chunk[start:])
}

// fullScreen passes keys to a full-screen program. An Enter that follows other
// keys is sent once the output has settled: those keys may have closed the
// program, and then the shell reads what follows and it has to be judged. It
// returns what is left to judge, which is nil when the program took it all.
func (g *Guard) fullScreen(ctx context.Context, keys []byte) ([]byte, error) {
	for len(keys) > 0 {
		i := slices.IndexFunc(keys, enterKey)
		if i != 0 {
			g.altKeys = true
		}
		if i < 0 {
			return nil, g.send(keys)
		}
		if i > 0 {
			if err := g.send(keys[:i]); err != nil {
				return nil, err
			}
			keys = keys[i:]
		}
		if g.altKeys {
			if policy, err := g.control.Policy(ctx); err == nil && policy.Empty() {
				return nil, g.send(keys)
			}
			g.waitEcho(ctx, 500*time.Millisecond)
			g.altKeys = false
			if !g.altScreen() {
				// The shell has what was typed; the line is what it shows.
				g.prefilled, g.closed = true, true
				return keys, nil
			}
		}
		// Ctrl-O can leave a line of the history at a shell's prompt.
		g.altKeys = keys[0] == 0x0f
		if err := g.send(keys[:1]); err != nil {
			return nil, err
		}
		keys = keys[1:]
	}
	return nil, nil
}

// forward sends keys that are not Enter, keeping count of what was typed.
func (g *Guard) forward(ctx context.Context, keys []byte) error {
	if len(keys) == 0 {
		return nil
	}
	g.ranLine(ctx)
	if !g.marked {
		g.takeMark(ctx)
	}
	out := append([]byte(nil), keys...)
	for i, b := range out {
		switch {
		// Ctrl-X Ctrl-E would run the line from an editor, unseen, and a
		// keyboard macro (Ctrl-X with a bracket or e) could press Enter.
		case g.lastByte == 0x18 && (b == 0x05 || b == '(' || b == 'e' || b == 'E'):
			out[i], g.simple = 0x07, false
		case b == 0x03:
			g.typed, g.simple, g.pending = g.typed[:0], true, ""
		case b == 0x7f || b == 0x08:
			if len(g.typed) > 0 {
				_, n := utf8.DecodeLastRune(g.typed)
				g.typed = g.typed[:len(g.typed)-n]
			}
		case b == 0x15 && g.simple:
			g.typed = g.typed[:0]
		case b == 0x04: // nothing, or the end of input
		case b < 0x20:
			g.simple = false
		default:
			if len(g.typed) <= MaxLineLen {
				g.typed = append(g.typed, b)
			}
		}
		g.lastByte = b
	}
	g.sent = true
	if err := g.send(out); err != nil {
		return err
	}
	// Ctrl-C starts a new line.
	if keys[len(keys)-1] == 0x03 {
		g.reset()
	}
	return nil
}

var (
	secretPromptRE = regexp.MustCompile(`(?i)(password|passphrase|passwd|passcode|\bpin\b|secret|token|verification code|one[- ]time|otp|parola|şifre)[^$#]{0,60}:\s*$`)
	promptEndRE    = regexp.MustCompile(`[$#>%] |': `)
)

// line is what Enter would run, as far as the guard can tell: the command line
// and other readings of the screen that may hold it.
type line struct {
	command string
	also    []string
	// each are readings of which one is the line, and it is not known which:
	// every one has to be allowed.
	each []string
	// hidden is input at a password prompt: not judged, not kept.
	hidden bool
	// blind is input the terminal did not echo anywhere else: judged, never
	// written down.
	blind bool
}

// readLine works out the command line from what was typed and what is shown.
func (g *Guard) readLine() line {
	g.mu.Lock()
	defer g.mu.Unlock()
	var l line
	typed := strings.TrimSpace(string(g.typed))
	cursorLine := g.term.CursorLine()

	var broken, glued string
	onScreen := false
	if g.marked && g.term.Clears() == g.clears {
		broken, glued, onScreen = g.term.TextFrom(g.mark)
		broken, glued = strings.TrimSpace(broken), strings.TrimSpace(glued)
	}
	// A history search takes the prompt's place, and moves the line.
	moved := onScreen && strings.TrimRight(g.term.Before(g.mark), " ") != strings.TrimRight(g.prompt, " ")
	echoed := typed != "" && (strings.Contains(cursorLine, typed) || strings.Contains(glued, typed))
	if !echoed && secretPromptRE.MatchString(cursorLine) && (broken == "" || broken == strings.TrimSpace(cursorLine)) {
		l.hidden = true
		return l
	}
	stripped, hasPrompt := "", false
	if p := strings.TrimLeft(g.prompt, " "); strings.TrimSpace(p) != "" && strings.HasPrefix(cursorLine, p) {
		stripped, hasPrompt = strings.TrimSpace(cursorLine[len(p):]), true
	}
	if hasPrompt {
		l.also = append(l.also, stripped)
	}
	for _, loc := range promptEndRE.FindAllStringIndex(cursorLine, 16) {
		l.also = append(l.also, strings.TrimSpace(cursorLine[loc[1]:]))
	}
	if moved && !g.prefilled {
		l.each = append(l.each, l.also...)
	}
	l.also = append(l.also, broken, glued, typed)
	if g.tail > 0 && g.tail < len(g.typed) {
		l.each = append(l.each, strings.TrimSpace(string(g.typed[g.tail:])))
	}

	switch {
	case g.prefilled, moved && !g.simple:
		l.command = cursorLine
		if hasPrompt {
			l.command = stripped
		} else if loc := promptEndRE.FindStringIndex(cursorLine); loc != nil {
			l.command = cursorLine[loc[1]:]
		}
	case g.simple && typed != "":
		l.command = string(g.typed)
		l.blind = !echoed
	case !g.sent:
		// Nothing typed: what the cursor's line shows is not this person's.
	case onScreen && hasPrompt && g.term.Feeds() > g.feeds:
		// The shell printed something and drew the line again (a completion
		// list, say): the line is the one under the cursor.
		l.command = stripped
	case onScreen:
		l.command = broken
	case hasPrompt:
		l.command = stripped
	default:
		l.command = cursorLine
		if loc := promptEndRE.FindStringIndex(cursorLine); loc != nil {
			l.command = cursorLine[loc[1]:]
		}
	}
	return l
}

// enter judges the line and then sends the key that runs it, or clears the
// line instead.
func (g *Guard) enter(ctx context.Context, key byte, input <-chan []byte) (bool, error) {
	g.ranLine(ctx)
	runKey := g.runKey(key)
	echoed := g.waitEcho(ctx, g.maxWait)
	if g.altScreen() {
		g.reset()
		return true, g.send([]byte{key})
	}
	if !g.marked {
		g.takeMark(ctx)
	}
	unseen := g.closed && !g.waitPrompt(ctx)
	l := g.readLine()
	pass := func(next string) (bool, error) {
		if runKey {
			g.mu.Lock()
			g.ran, g.ranFeeds, g.ranNext = key != '\t' && key != 0x05, g.term.Feeds(), next
			g.mu.Unlock()
			g.simple = g.simple && key == 0x04
			if key == 0x04 {
				g.tail = len(g.typed)
			}
			g.sent, g.lastByte = true, key
			return true, g.send([]byte{key})
		}
		if next != "" && g.pending == "" {
			g.pendingPrompt = g.prompt
		}
		g.pending = next
		g.reset()
		// Ctrl-O also puts the next line of the history at the new prompt.
		g.prefilled, g.lastByte = key == 0x0f, key
		return true, g.send([]byte{key})
	}
	if l.hidden {
		return pass(g.pending)
	}
	policy, err := g.control.Policy(ctx)
	if err != nil {
		return false, g.refuse("the command rules could not be read")
	}
	if policy.Empty() {
		return pass("")
	}
	// Editing keys were sent and nothing came back, or no prompt has come up
	// since a full-screen program closed: the screen does not show what the
	// shell would run.
	if unseen || (!g.simple && g.sent && !echoed) {
		return false, g.refuse("the command line could not be read")
	}

	full, also := l.command, l.also
	if key == '#' {
		// This key takes the comment sign away and runs the rest.
		full = strings.TrimLeft(full, "# \t")
	}
	if g.pending != "" {
		prompt := strings.TrimSpace(g.prompt)
		continues, back := strings.HasSuffix(prompt, ">"), prompt != "" && g.prompt == g.pendingPrompt
		if back && !continues {
			// The shell is at its own prompt again: the command had ended.
			g.pending = ""
		} else {
			if back || !continues {
				l.each = append(l.each, full)
			}
			also = append(also, full)
			full = g.pending + full
		}
	}
	if rerunsHistory(full) {
		return false, g.refuse("a line that runs an earlier one (!, fc) cannot be checked; recall it with the arrow keys, or quote the !")
	}
	res := policy.evaluate(full, also)
	for _, reading := range l.each {
		res.keepStricter(policy.evaluate(reading, nil))
	}
	if len(full) > MaxLineLen || len(g.typed) > MaxLineLen {
		res = Result{Action: ActionBlock, Rule: Rule{Name: "line too long"}}
	}
	next := ""
	if p := parse(full); p.incomplete && len(full)+1 < MaxLineLen {
		next = full + p.join
	}
	m := newMatch(res, full)
	if l.blind {
		m.Command, m.Line = "", ""
	}
	switch res.Action {
	case ActionAlert:
		m.Outcome = OutcomeAlerted
		g.control.Report(m)
	case ActionBlock:
		m.Outcome = OutcomeBlocked
		g.control.Report(m)
		return false, g.refuse("command blocked by the SSH command policy" + ruleSuffix(res.Rule))
	case ActionApproval:
		if l.blind || !reviewable(full) {
			m.Outcome = OutcomeBlocked
			g.control.Report(m)
			return false, g.refuse("command blocked: an approver could not be shown all of it" + ruleSuffix(res.Rule))
		}
		m.Outcome = g.hold(ctx, m, input)
		g.control.Report(m)
		if m.Outcome != OutcomeApproved {
			reason := "command not approved" + ruleSuffix(res.Rule)
			if m.Outcome == OutcomeCancelled {
				reason = "approval request cancelled"
			}
			return false, g.refuse(reason)
		}
		g.notify("\r\n[openidx] approved\r\n")
	}
	return pass(next)
}

func ruleSuffix(r Rule) string {
	if r.Name == "" {
		return ""
	}
	return " (rule: " + printable(r.Name) + ")"
}

// printable keeps a name from carrying control sequences to the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		return r
	}, s)
}

// refuse clears the target's line instead of running it: to its end, back to
// its start, and Ctrl-C.
func (g *Guard) refuse(reason string) error {
	g.pending = ""
	g.reset()
	g.notify("\r\n[openidx] " + reason + "\r\n")
	clearLine := []byte{0x05, 0x15, 0x03}
	if g.lastByte == esc {
		// Escape Ctrl-E would expand the line, running its substitutions.
		clearLine = append([]byte{0x07}, clearLine...)
	}
	g.lastByte = 0x03
	return g.send(clearLine)
}

// hold waits for the decision on a command. Meanwhile what is typed is
// dropped, except Ctrl-C, which withdraws the request.
func (g *Guard) hold(ctx context.Context, m Match, input <-chan []byte) string {
	g.notify("\r\n[openidx] this command needs approval; waiting. Press Ctrl-C to cancel.\r\n")
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	decided := make(chan bool, 1)
	go func() { decided <- g.control.Approve(actx, m) }()
	for {
		select {
		case ok := <-decided:
			if ok && ctx.Err() == nil {
				return OutcomeApproved
			}
			return OutcomeDenied
		case chunk, open := <-input:
			if !open || bytes.IndexByte(chunk, 0x03) >= 0 {
				cancel()
				<-decided
				return OutcomeCancelled
			}
		}
	}
}
