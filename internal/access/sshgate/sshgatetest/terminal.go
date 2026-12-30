package sshgatetest

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

// Screen collects what a test's client is shown.
type Screen struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	read int
}

// Write implements io.Writer.
func (s *Screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

// Expect waits for text to appear after what earlier calls consumed.
func (s *Screen) Expect(t testing.TB, text string) {
	t.Helper()
	if !s.Within(15*time.Second, text) {
		s.mu.Lock()
		defer s.mu.Unlock()
		t.Fatalf("waited for %q; the screen since the last step is %q", text, s.buf.String()[s.read:])
	}
}

// Within waits, for at most d, for text to appear after what earlier calls
// consumed, and reports whether it did.
func (s *Screen) Within(d time.Duration, text string) bool {
	for deadline := time.Now().Add(d); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		i := strings.Index(s.buf.String()[s.read:], text)
		if i >= 0 {
			s.read += i + len(text)
		}
		s.mu.Unlock()
		if i >= 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// All is everything shown so far.
func (s *Screen) All() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
