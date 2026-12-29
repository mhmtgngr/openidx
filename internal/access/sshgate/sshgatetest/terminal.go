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
	deadline := time.Now().Add(15 * time.Second)
	var seen string
	for time.Now().Before(deadline) {
		s.mu.Lock()
		all := s.buf.String()
		i := strings.Index(all[s.read:], text)
		if i >= 0 {
			s.read += i + len(text)
		}
		seen = all[s.read:]
		s.mu.Unlock()
		if i >= 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("waited for %q; the screen since the last step is %q", text, seen)
}

// All is everything shown so far.
func (s *Screen) All() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
