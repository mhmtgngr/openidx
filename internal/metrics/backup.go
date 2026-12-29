package metrics

import (
	"os"
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// NewBackupFreshnessGauge reports when the newest database dump in dir was
// written, under the name pg-backup.sh writes to the node-exporter textfile, so
// the OpenIDXBackupStale alert reads both. It is for the Compose
// backup-scheduler (deployments/docker/scripts/backup.sh), which gives a dump
// its final name only when the dump is complete.
//
// With no dump to see (none yet, or dir unreadable) it reports since, the time
// the process started, so an install that never backs up goes stale too.
func NewBackupFreshnessGauge(dir string, since time.Time) prometheus.GaugeFunc {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        "openidx_backup_last_success_timestamp_seconds",
		Help:        "Unix time of the newest complete database backup; the process start time when there is none.",
		ConstLabels: prometheus.Labels{"kind": "local"},
	}, func() float64 {
		var newest time.Time
		// The pattern is fixed and valid, the only error Glob has.
		files, _ := filepath.Glob(filepath.Join(dir, "openidx_backup_*.sql.gz"))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
		if newest.IsZero() {
			newest = since
		}
		return float64(newest.Unix())
	})
}
