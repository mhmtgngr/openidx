package tray

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/openidx/openidx/agent/internal/desktoppam"
)

// causeWords is the tray's title and action for one server cause code.
type causeWords struct{ Title, Action string }

// recheckEvery and recheckLimit pace the wait for the device's next report.
const (
	recheckEvery = 5 * time.Second
	recheckLimit = 60 * time.Second
)

// errReportTimeout: the device sent no newer report in the time allowed.
var errReportTimeout = errors.New("the device has not reported again")

// rungMark is how a ladder step reads in a message box.
var rungMark = map[string]string{"pass": "✓", "fail": "✗", "advisory": "!"}

// diagnosisText words the server's answer for a message box: the place's
// name, one line per ladder step, then the cause to fix first. Only codes
// come from the server; every sentence is the tray's own, and a code this
// build has no words for reads as UNKNOWN, never as itself.
func diagnosisText(s *strs, causes map[string]causeWords, stages map[string]string, d *desktoppam.Diagnosis) string {
	var b strings.Builder
	if d.Name != "" {
		b.WriteString(d.Name)
		b.WriteString("\n\n")
	}
	for _, r := range d.Ladder {
		name, ok := stages[r.Stage]
		if !ok {
			continue
		}
		mark, ok := rungMark[r.State]
		if !ok {
			mark = "–"
		}
		b.WriteString(mark + " " + name + "\n")
	}
	if d.Healthy || len(d.Causes) == 0 {
		b.WriteString("\n" + s.DiagNothingWrong)
		return b.String()
	}
	w, ok := causes[d.Causes[0]]
	if !ok {
		w = causes["UNKNOWN"]
	}
	b.WriteString("\n" + w.Title + "\n" + w.Action)
	return b.String()
}

// offersRecheck says whether waiting for the device's next report can help:
// only a failed security check is fixed on the device and seen at the next
// report; a removed, suspended or unapproved device is not.
func offersRecheck(d *desktoppam.Diagnosis) bool {
	for _, c := range d.Causes {
		if c == "POSTURE_FAIL" {
			return true
		}
	}
	return false
}

// waitForReport asks poll every `every` until an answer rests on a report
// newer than since (any report when since is nil), for at most limit. The
// device re-checks itself about every half minute; nothing is started here.
// Only server times are compared.
func waitForReport(ctx context.Context, since *time.Time, every, limit time.Duration,
	poll func(context.Context) (*desktoppam.Diagnosis, error)) (*desktoppam.Diagnosis, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errReportTimeout
			}
			return nil, ctx.Err()
		case <-tick.C:
		}
		d, err := poll(ctx)
		if err != nil {
			if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errReportTimeout
			}
			return nil, err
		}
		if d.ReportedAt != nil && (since == nil || d.ReportedAt.After(*since)) {
			return d, nil
		}
	}
}

// wordsFor is the cause and stage table for a string table's language.
func wordsFor(s *strs) (map[string]causeWords, map[string]string) {
	if s.Lang == "tr" {
		return causeWordsTR, stageWordsTR
	}
	return causeWordsEN, stageWordsEN
}
