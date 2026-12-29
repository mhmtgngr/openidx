package metrics

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestBackupFreshnessGauge(t *testing.T) {
	dir := t.TempDir()
	since := time.Unix(1000, 0)
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewBackupFreshnessGauge(dir, since))
	write := func(name string, at int64) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Unix(at, 0), time.Unix(at, 0)); err != nil {
			t.Fatal(err)
		}
	}
	want := func(at float64, when string) {
		t.Helper()
		families, err := reg.Gather()
		if err != nil || len(families) != 1 {
			t.Fatalf("%s: gathered %d families: %v", when, len(families), err)
		}
		if got := families[0].GetMetric()[0].GetGauge().GetValue(); got != at {
			t.Fatalf("%s: %v, want %v", when, got, at)
		}
	}

	want(1000, "no dump yet")
	write("openidx_backup_20260101_000000.sql.gz.partial", 9000)
	want(1000, "an unfinished dump is not a backup")
	write("openidx_backup_20260101_060000.sql.gz", 3000)
	write("openidx_backup_20260101_000000.sql.gz", 2000)
	want(3000, "the newest dump")
}
