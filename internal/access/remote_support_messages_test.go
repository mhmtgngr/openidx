package access

import (
	"testing"
	"time"
)

func TestSignalingMessageShape(t *testing.T) {
	for message, want := range map[string]bool{
		`{"type":"sdp","payload":{"sdp":"v=0"}}`: true,
		`{"event":"tap","x":1,"y":2}`:            true,
		`{"payload":"nameless"}`:                 false,
		`{"type":7}`:                             false,
		`["sdp"]`:                                false,
		`"sdp"`:                                  false,
		`not json`:                               false,
	} {
		if got := isSignalingMessage([]byte(message)); got != want {
			t.Errorf("%s: %v, want %v", message, got, want)
		}
	}
}

func TestSignalingMessageBudget(t *testing.T) {
	now := time.Now()
	b := messageBudget{}
	for i := range signalingBurst {
		if !b.allow(now) {
			t.Fatalf("message %d of a permitted burst was refused", i+1)
		}
	}
	if b.allow(now) {
		t.Error("a message past the burst was allowed")
	}
	steady := messageBudget{}
	for i := range 20 * signalingPerSecond {
		now = now.Add(time.Second / signalingPerSecond)
		if !steady.allow(now) {
			t.Fatalf("message %d at the permitted rate was refused", i+1)
		}
	}
}
