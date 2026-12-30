package sshgate

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// Term follows a terminal's output far enough to know what a line shows:
// printing, wrapping, cursor movement, erasing, inserting and deleting, and
// whether a full-screen program holds the alternate screen. Colours and the
// like are read and dropped.
type Term struct {
	cols, rows int
	// lines holds scrolled-off rows, then the screen from top.
	lines []termLine
	top   int
	// base counts rows dropped from the front of lines, so a Pos stays valid.
	base     int
	cx, cy   int
	wrapNext bool
	noWrap   bool
	alt      bool
	sx, sy   int // saved cursor
	ax, ay   int // the cursor kept across the alternate screen
	rTop     int
	rBottom  int
	// feeds counts line feeds, clears counts screen erasures.
	feeds, clears int

	state   int
	params  []byte
	partial []byte // an unfinished UTF-8 rune
}

type termLine struct {
	cells   []rune // 0 is blank, -1 the second half of a wide character
	wrapped bool   // continues the line above
}

// Pos is a place on the terminal that survives scrolling.
type Pos struct{ Line, Col int }

const (
	stNormal = iota
	stEsc
	stEscInter
	stCSI
	stString    // OSC, DCS, APC, PM: until BEL or ST
	stStringEsc // ESC inside a string
)

const scrollback = 400

// NewTerm returns an empty terminal of the given size.
func NewTerm(cols, rows int) *Term {
	t := &Term{}
	t.cols, t.rows = 80, 24
	t.lines = make([]termLine, 24)
	t.rBottom = 23
	t.Resize(cols, rows)
	return t
}

// Resize changes the size, as a window-change on the target's pty does.
func (t *Term) Resize(cols, rows int) {
	if cols < 1 || rows < 1 || cols > 2000 || rows > 1000 {
		return
	}
	cursor := t.top + t.cy
	for len(t.lines) < rows {
		t.lines = append(t.lines, termLine{})
	}
	t.cols, t.rows = cols, rows
	t.top = max(0, len(t.lines)-rows)
	if cursor < t.top {
		t.lines = t.lines[:cursor+rows]
		t.top = cursor
	}
	t.cy = min(rows-1, max(0, cursor-t.top))
	t.cx = min(t.cx, cols-1)
	t.rTop, t.rBottom = 0, rows-1
	t.wrapNext = false
}

// Alt reports whether the alternate screen is in use.
func (t *Term) Alt() bool { return t.alt }

// Cursor is where the next character goes.
func (t *Term) Cursor() Pos { return Pos{Line: t.base + t.top + t.cy, Col: t.cx} }

// Feeds and Clears count line feeds and screen erasures so far.
func (t *Term) Feeds() int  { return t.feeds }
func (t *Term) Clears() int { return t.clears }

// AtEnd reports whether nothing is shown right of the cursor.
func (t *Term) AtEnd() bool {
	c := t.lines[t.top+t.cy].cells
	return strings.TrimSpace(cellsText(c[min(t.cx, len(c)):])) == ""
}

func cellsText(c []rune) string {
	var b strings.Builder
	for _, r := range c {
		switch r {
		case -1:
		case 0:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (t *Term) rowText(i int) string { return cellsText(t.lines[i].cells) }

// Before is the text of the cursor's row left of p.
func (t *Term) Before(p Pos) string {
	i := p.Line - t.base
	if i < 0 || i >= len(t.lines) {
		return ""
	}
	c := t.lines[i].cells
	return cellsText(c[:min(p.Col, len(c))])
}

// CursorLine is the logical line the cursor is in: its row joined with the
// rows it wrapped from and onto.
func (t *Term) CursorLine() string {
	i := t.top + t.cy
	for i > 0 && t.lines[i].wrapped {
		i--
	}
	var b strings.Builder
	b.WriteString(t.fullRow(i))
	for j := i + 1; j < len(t.lines) && t.lines[j].wrapped; j++ {
		b.WriteString(t.fullRow(j))
	}
	return strings.TrimRight(b.String(), " ")
}

// fullRow is a row padded to its width when the next one continues it.
func (t *Term) fullRow(i int) string {
	s := t.rowText(i)
	if i+1 < len(t.lines) && t.lines[i+1].wrapped {
		for n := len(t.lines[i].cells); n < t.cols; n++ {
			s += " "
		}
	}
	return s
}

// TextFrom is everything shown from p to the end of the screen: broken is with a
// newline where a row did not wrap, glued without, for a shell that moved to
// the next row itself. ok is false when p is gone or below the cursor's line.
func (t *Term) TextFrom(p Pos) (broken, glued string, ok bool) {
	i := p.Line - t.base
	if i < 0 || i >= len(t.lines) || i > t.top+t.cy {
		return "", "", false
	}
	var a, g strings.Builder
	for j := i; j < len(t.lines); j++ {
		s := t.fullRow(j)
		if j == i {
			c := t.lines[j].cells
			s = strings.TrimPrefix(s, cellsText(c[:min(p.Col, len(c))]))
		}
		if j > i && !t.lines[j].wrapped {
			a.WriteByte('\n')
		}
		a.WriteString(s)
		g.WriteString(s)
	}
	return strings.TrimRight(a.String(), " \n"), strings.TrimRight(g.String(), " "), true
}

// Write feeds the target's output to the terminal.
func (t *Term) Write(p []byte) (int, error) {
	for _, b := range p {
		t.byte(b)
	}
	return len(p), nil
}

func (t *Term) byte(b byte) {
	switch t.state {
	case stString:
		switch b {
		case 0x07, 0x18, 0x1a:
			t.state = stNormal
		case 0x1b:
			t.state = stStringEsc
		}
		return
	case stStringEsc:
		t.state = stNormal
		if b != '\\' {
			t.state = stEsc
			t.byte(b)
		}
		return
	}
	// Control characters act inside escape sequences too.
	if b < 0x20 {
		t.partial = t.partial[:0]
		t.control(b)
		return
	}
	switch t.state {
	case stEsc:
		t.escape(b)
	case stEscInter:
		if b >= 0x30 {
			t.state = stNormal
		}
	case stCSI:
		if b >= 0x40 && b <= 0x7e {
			t.state = stNormal
			t.csi(b)
		} else if len(t.params) < 64 {
			t.params = append(t.params, b)
		}
	default:
		if b == 0x7f {
			return
		}
		if b < 0x80 && len(t.partial) == 0 {
			t.print(rune(b))
			return
		}
		t.partial = append(t.partial, b)
		if !utf8.FullRune(t.partial) {
			return
		}
		r, _ := utf8.DecodeRune(t.partial)
		t.partial = t.partial[:0]
		t.print(r)
	}
}

func (t *Term) control(b byte) {
	switch b {
	case 0x1b:
		t.state = stEsc
	case 0x18, 0x1a:
		t.state = stNormal
	case '\r':
		t.cx, t.wrapNext = 0, false
	case '\n', 0x0b, 0x0c:
		t.feeds++
		t.index()
		t.wrapNext = false
	case 0x08:
		if t.cx > 0 {
			t.cx--
		}
		t.wrapNext = false
	case '\t':
		t.cx = min(t.cols-1, (t.cx/8+1)*8)
	}
}

func (t *Term) escape(b byte) {
	t.state = stNormal
	switch b {
	case '[':
		t.state, t.params = stCSI, t.params[:0]
	case ']', 'P', '_', '^', 'X':
		t.state = stString
	case '7':
		t.sx, t.sy = t.cx, t.cy
	case '8':
		t.moveTo(t.sx, t.sy)
	case 'D':
		t.index()
	case 'E':
		t.cx = 0
		t.index()
	case 'M':
		t.reverseIndex()
	case 'c':
		t.alt, t.rTop, t.rBottom = false, 0, t.rows-1
		t.erase(2)
		t.moveTo(0, 0)
	default:
		if b >= 0x20 && b <= 0x2f {
			t.state = stEscInter
		}
	}
}

func (t *Term) moveTo(x, y int) {
	t.cx = max(0, min(t.cols-1, x))
	t.cy = max(0, min(t.rows-1, y))
	t.wrapNext = false
}

// scrollUp moves the rows of the scroll region up by one; a line leaving the
// top of the whole screen is kept as scrollback.
func (t *Term) scrollUp() {
	if t.rTop == 0 && t.rBottom == t.rows-1 {
		t.lines = append(t.lines, termLine{})
		t.top++
		if t.top > scrollback {
			drop := t.top - scrollback
			t.lines = append([]termLine(nil), t.lines[drop:]...)
			t.top -= drop
			t.base += drop
		}
		return
	}
	a, b := t.top+t.rTop, t.top+t.rBottom
	copy(t.lines[a:b], t.lines[a+1:b+1])
	t.lines[b] = termLine{}
}

func (t *Term) index() {
	if t.alt {
		return
	}
	if t.cy == t.rBottom {
		t.scrollUp()
	} else if t.cy < t.rows-1 {
		t.cy++
	}
}

func (t *Term) reverseIndex() {
	if t.alt {
		return
	}
	if t.cy != t.rTop {
		t.cy = max(0, t.cy-1)
		return
	}
	a, b := t.top+t.rTop, t.top+t.rBottom
	copy(t.lines[a+1:b+1], t.lines[a:b])
	t.lines[a] = termLine{}
}

func runeWidth(r rune) int {
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

func (t *Term) row() *termLine { return &t.lines[t.top+t.cy] }

func (t *Term) pad(n int) {
	l := t.row()
	for len(l.cells) < n {
		l.cells = append(l.cells, 0)
	}
}

func (t *Term) print(r rune) {
	w := runeWidth(r)
	if w == 0 || t.alt {
		return
	}
	if t.wrapNext || t.cx+w > t.cols {
		if !t.noWrap {
			t.cx = 0
			t.index()
			t.row().wrapped = true
		} else {
			t.cx = max(0, t.cols-w)
		}
		t.wrapNext = false
	}
	t.pad(t.cx + w)
	l := t.row()
	l.cells[t.cx] = r
	if w == 2 {
		l.cells[t.cx+1] = -1
	}
	t.cx += w
	if t.cx >= t.cols {
		t.cx = t.cols - 1
		t.wrapNext = true
	}
}

// erase is CSI J.
func (t *Term) erase(mode int) {
	if t.alt {
		return
	}
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			t.lines[t.top+i] = termLine{}
		}
	}
	switch mode {
	case 0:
		t.eraseLine(0)
		blank(t.cy+1, t.rows)
	case 1:
		t.eraseLine(1)
		blank(0, t.cy)
	default:
		t.clears++
		blank(0, t.rows)
	}
}

// eraseLine is CSI K.
func (t *Term) eraseLine(mode int) {
	if t.alt {
		return
	}
	l := t.row()
	switch mode {
	case 0:
		if t.cx < len(l.cells) {
			l.cells = l.cells[:t.cx]
		}
		// What followed on the next row is no longer part of this line.
		if i := t.top + t.cy + 1; i < len(t.lines) {
			t.lines[i].wrapped = false
		}
	case 1:
		for i := 0; i <= t.cx && i < len(l.cells); i++ {
			l.cells[i] = 0
		}
	default:
		l.cells = nil
	}
}

func (t *Term) csi(final byte) {
	private := len(t.params) > 0 && t.params[0] >= '<' && t.params[0] <= '?'
	var nums []int
	n, has := 0, false
	for _, b := range t.params {
		switch {
		case b >= '0' && b <= '9':
			n, has = min(n*10+int(b-'0'), 100000), true
		case b == ';' || b == ':':
			nums = append(nums, n)
			n, has = 0, false
		}
	}
	if has || len(nums) > 0 {
		nums = append(nums, n)
	}
	arg := func(i, def int) int {
		if i < len(nums) && nums[i] > 0 {
			return nums[i]
		}
		return def
	}
	if private {
		if t.params[0] == '?' && (final == 'h' || final == 'l') {
			for _, m := range nums {
				switch m {
				case 47, 1047, 1049:
					set := final == 'h'
					if m == 1049 && set && !t.alt {
						t.ax, t.ay = t.cx, t.cy
					} else if m == 1049 && !set && t.alt {
						t.moveTo(t.ax, t.ay)
					}
					t.alt = set
					t.wrapNext = false
				case 7:
					t.noWrap = final == 'l'
				}
			}
		}
		return
	}
	switch final {
	case 'A':
		t.moveTo(t.cx, t.cy-arg(0, 1))
	case 'B', 'e':
		t.moveTo(t.cx, t.cy+arg(0, 1))
	case 'C', 'a':
		t.moveTo(t.cx+arg(0, 1), t.cy)
	case 'D':
		t.moveTo(t.cx-arg(0, 1), t.cy)
	case 'E':
		t.moveTo(0, t.cy+arg(0, 1))
	case 'F':
		t.moveTo(0, t.cy-arg(0, 1))
	case 'G', '`':
		t.moveTo(arg(0, 1)-1, t.cy)
	case 'd':
		t.moveTo(t.cx, arg(0, 1)-1)
	case 'H', 'f':
		t.moveTo(arg(1, 1)-1, arg(0, 1)-1)
	case 'J':
		t.erase(arg(0, 0))
	case 'K':
		t.eraseLine(arg(0, 0))
	case 's':
		t.sx, t.sy = t.cx, t.cy
	case 'u':
		t.moveTo(t.sx, t.sy)
	case 'r':
		top, bottom := arg(0, 1)-1, arg(1, t.rows)-1
		if top >= 0 && top < bottom && bottom < t.rows {
			t.rTop, t.rBottom = top, bottom
			t.moveTo(0, 0)
		}
	}
	if t.alt {
		return
	}
	switch final {
	case '@': // insert blanks
		c := min(arg(0, 1), t.cols-t.cx)
		if l := t.row(); t.cx < len(l.cells) {
			tail := append(make([]rune, c), l.cells[t.cx:]...)
			l.cells = append(l.cells[:t.cx], tail...)
			if len(l.cells) > t.cols {
				l.cells = l.cells[:t.cols]
			}
		}
	case 'P': // delete characters
		if l := t.row(); t.cx < len(l.cells) {
			c := min(arg(0, 1), len(l.cells)-t.cx)
			l.cells = append(l.cells[:t.cx], l.cells[t.cx+c:]...)
		}
	case 'X': // erase characters
		l := t.row()
		for i := t.cx; i < len(l.cells) && i < t.cx+arg(0, 1); i++ {
			l.cells[i] = 0
		}
	case 'L', 'M':
		if t.cy < t.rTop || t.cy > t.rBottom {
			return
		}
		a, b := t.top+t.cy, t.top+t.rBottom
		for i := 0; i < min(arg(0, 1), b-a+1); i++ {
			if final == 'L' {
				copy(t.lines[a+1:b+1], t.lines[a:b])
				t.lines[a] = termLine{}
			} else {
				copy(t.lines[a:b], t.lines[a+1:b+1])
				t.lines[b] = termLine{}
			}
		}
	case 'S', 'T':
		for i := 0; i < min(arg(0, 1), t.rows); i++ {
			if final == 'S' {
				t.scrollUp()
			} else {
				a, b := t.top+t.rTop, t.top+t.rBottom
				copy(t.lines[a+1:b+1], t.lines[a:b])
				t.lines[a] = termLine{}
			}
		}
	}
}
