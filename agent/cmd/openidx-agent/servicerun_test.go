package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// TestServiceRunGoesStraightToTheDispatcher guards the MSI upgrade fix: the
// SCM command line must be recognised before cobra so svc.Run is the first
// thing `service run` does.
func TestServiceRunGoesStraightToTheDispatcher(t *testing.T) {
	dir, ok := serviceRunArgs([]string{"service", "run", "--config-dir", `C:\ProgramData\OpenIDX\agent`})
	if !ok || dir != `C:\ProgramData\OpenIDX\agent` {
		t.Fatalf("got %q %v", dir, ok)
	}
	if dir, ok := serviceRunArgs([]string{"service", "run", "--config-dir=/x"}); !ok || dir != "/x" {
		t.Fatalf("= form: got %q %v", dir, ok)
	}
	if _, ok := serviceRunArgs([]string{"service", "run"}); !ok {
		t.Fatal("bare service run not recognised")
	}
	for _, a := range [][]string{{"service", "install"}, {"run"}, {}, {"enroll"}} {
		if _, ok := serviceRunArgs(a); ok {
			t.Fatalf("%v wrongly treated as service run", a)
		}
	}
}

// The service's log reaches the file the environment names, at the service's
// level, and no file is made when it names none.
func TestAlsoLogTo(t *testing.T) {
	level := zap.NewAtomicLevelAt(zap.InfoLevel)
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")

	alsoLogTo(zap.NewNop(), "", level).Info("nowhere")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("with no path: %v, %v", entries, err)
	}

	l := alsoLogTo(zap.NewNop(), path, level)
	l.Debug("below the level")
	l.Info("this device has been revoked")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "this device has been revoked") || strings.Contains(string(got), "below the level") {
		t.Errorf("log file holds %q", got)
	}
}
