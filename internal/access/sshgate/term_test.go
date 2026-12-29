package sshgate

import (
	"math/rand"
	"strings"
	"testing"
)

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestTermShowsWhatALineShows(t *testing.T) {
	for name, c := range map[string]struct {
		out, want string
	}{
		"plain":              {"$ ls", "$ ls"},
		"backspace":          {"$ lx\bs", "$ ls"},
		"erase to end":       {"$ rm -rf\r$ ls\x1b[K", "$ ls"},
		"cursor left, type":  {"$ cat\x1b[3Ds", "$ sat"},
		"insert":             {"$ rm /\x1b[1D\x1b[4@-rf ", "$ rm -rf /"},
		"delete":             {"$ rxxm\x1b[3D\x1b[2P", "$ rm"},
		"column":             {"$ aaaa\x1b[3Gbb", "$ bbaa"},
		"colours and title":  {"\x1b]0;title\x07\x1b[1;32m$\x1b[0m ls", "$ ls"},
		"utf-8 in two reads": {"$ echo \xc5\x9f", "$ echo ş"},
		"wide":               {"$ 漢字", "$ 漢字"},
		"redrawn row":        {"old output\r\n$ x\r\x1b[2K$ y", "$ y"},
	} {
		term := NewTerm(40, 5)
		for i := 0; i < len(c.out); i++ { // one byte at a time
			_, _ = term.Write([]byte{c.out[i]})
		}
		if got := term.CursorLine(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestTermWrapAndScroll(t *testing.T) {
	term := NewTerm(10, 3)
	_, _ = term.Write([]byte("a\r\nb\r\nc\r\n$ "))
	mark := term.Cursor()
	_, _ = term.Write([]byte("echo one two three four five"))
	if got := term.CursorLine(); got != "$ echo one two three four five" {
		t.Errorf("wrapped line: %q", got)
	}
	broken, _, ok := term.TextFrom(mark)
	if !ok || broken != "echo one two three four five" {
		t.Errorf("from the mark, after scrolling: %q %v", broken, ok)
	}
}

func TestTermAlternateScreen(t *testing.T) {
	term := NewTerm(20, 3)
	_, _ = term.Write([]byte("$ vi"))
	_, _ = term.Write([]byte("\x1b[?1049h\x1b[2Jtext in the editor"))
	if !term.Alt() {
		t.Fatal("the alternate screen was not seen")
	}
	_, _ = term.Write([]byte("\x1b[?1049l"))
	if term.Alt() || term.CursorLine() != "$ vi" {
		t.Errorf("after the editor: alt=%v line=%q", term.Alt(), term.CursorLine())
	}
}

// An editor leaves the cursor wherever it was working; the terminal puts it
// back where the shell had it (1049), and so must the line the guard reads.
func TestTermPutsTheCursorBackAfterTheAlternateScreen(t *testing.T) {
	term := NewTerm(20, 5)
	_, _ = term.Write([]byte("$ vi"))
	mark := term.Cursor()
	_, _ = term.Write([]byte("\x1b[?1049h\x1b[5;9Htext\x1b[?1049l"))
	if got := term.Cursor(); got != mark {
		t.Errorf("after the editor the cursor is at %+v, want %+v", got, mark)
	}
	// 47 switches screens and saves no cursor.
	_, _ = term.Write([]byte("\x1b[?47h\x1b[5;9H\x1b[?47l"))
	if got := term.Cursor(); got == mark {
		t.Error("a cursor nobody saved was restored")
	}
}

// Whatever a target prints, following it does not stop the service.
func TestTermReadsAnything(t *testing.T) {
	r := rand.New(rand.NewSource(1)) //nolint:gosec // test
	pieces := []string{"\x1b[", "\x1b", "?", ";", "0", "1", "5", "24", "99999", "H", "J", "K", "L", "M", "P", "@", "X", "S", "T",
		"r", "s", "u", "A", "B", "C", "D", "d", "G", "?1049h", "?1049l", "?7l", "?7h", "\n", "\r", "\t", "\b", "x", "\u4e16", "\u0301", "\xff", "abcdefgh"}
	for round := 0; round < 300; round++ {
		term := NewTerm(80, 24)
		var marks []Pos
		for i := 0; i < 2000; i++ {
			switch r.Intn(40) {
			case 0:
				term.Resize(1+r.Intn(90), 1+r.Intn(30))
			case 1:
				marks = append(marks, term.Cursor())
			case 2:
				for _, m := range marks {
					term.TextFrom(m)
					term.Before(m)
				}
				term.CursorLine()
				term.AtEnd()
			default:
				_, _ = term.Write([]byte(pieces[r.Intn(len(pieces))]))
			}
		}
	}
}
