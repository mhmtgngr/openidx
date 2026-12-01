package tray

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openidx/openidx/agent/internal/desktoppam"
)

func postureLadder() *desktoppam.Diagnosis {
	return &desktoppam.Diagnosis{
		Name: "PRTG Server 1",
		Ladder: []desktoppam.Rung{
			{Stage: "network", State: "pass"},
			{Stage: "agent", State: "pass"},
			{Stage: "device_trust", State: "fail", Causes: []string{"POSTURE_FAIL"}},
			{Stage: "person", State: "skipped"},
			{Stage: "service", State: "advisory"},
		},
		Causes: []string{"POSTURE_FAIL"},
	}
}

func TestDiagnosisTextWordsTheLadderAndTheFirstCause(t *testing.T) {
	got := diagnosisText(&enStrings, causeWordsEN, stageWordsEN, postureLadder())
	want := []string{
		"PRTG Server 1",
		"✓ Network",
		"✓ Agent",
		"✗ Device trust",
		"– You",
		"! The server",
		causeWordsEN["POSTURE_FAIL"].Title,
		causeWordsEN["POSTURE_FAIL"].Action,
	}
	at := 0
	for _, w := range want {
		i := strings.Index(got[at:], w)
		if i < 0 {
			t.Fatalf("%q missing or out of order in:\n%s", w, got)
		}
		at += i + len(w)
	}
	if !strings.HasPrefix(got, "PRTG Server 1") {
		t.Errorf("the place's name comes first:\n%s", got)
	}
}

func TestDiagnosisTextInTurkish(t *testing.T) {
	got := diagnosisText(&trStrings, causeWordsTR, stageWordsTR, postureLadder())
	if !strings.Contains(got, causeWordsTR["POSTURE_FAIL"].Title) || !strings.Contains(got, stageWordsTR["device_trust"]) {
		t.Errorf("not Turkish:\n%s", got)
	}
}

func TestDiagnosisTextNeverShowsARawCode(t *testing.T) {
	d := &desktoppam.Diagnosis{
		Name:   "X",
		Ladder: []desktoppam.Rung{{Stage: "stage_from_the_future", State: "fail", Causes: []string{"SOMETHING_NEWER"}}},
		Causes: []string{"SOMETHING_NEWER"},
	}
	got := diagnosisText(&enStrings, causeWordsEN, stageWordsEN, d)
	if strings.Contains(got, "SOMETHING_NEWER") || strings.Contains(got, "stage_from_the_future") {
		t.Errorf("raw code shown:\n%s", got)
	}
	if !strings.Contains(got, causeWordsEN["UNKNOWN"].Title) {
		t.Errorf("unknown cause not worded:\n%s", got)
	}
}

func TestDiagnosisTextWhenNothingFails(t *testing.T) {
	d := &desktoppam.Diagnosis{Name: "X", Healthy: true, Ladder: []desktoppam.Rung{{Stage: "network", State: "pass"}}}
	if got := diagnosisText(&enStrings, causeWordsEN, stageWordsEN, d); !strings.Contains(got, enStrings.DiagNothingWrong) {
		t.Errorf("healthy:\n%s", got)
	}
}

func TestOffersRecheckOnlyForAFailedSecurityCheck(t *testing.T) {
	if !offersRecheck(postureLadder()) {
		t.Error("POSTURE_FAIL should offer a re-check")
	}
	for _, c := range []string{"DEVICE_REVOKED", "DEVICE_SUSPENDED", "DEVICE_PENDING", "NOT_ASSIGNED"} {
		if offersRecheck(&desktoppam.Diagnosis{Causes: []string{c}}) {
			t.Errorf("%s offers a re-check", c)
		}
	}
}

func at(s string) *time.Time {
	v, _ := time.Parse(time.RFC3339, s)
	return &v
}

func TestWaitForReportTakesTheFirstNewerReport(t *testing.T) {
	answers := []*desktoppam.Diagnosis{
		{ReportedAt: at("2026-12-01T10:00:00Z")},
		{ReportedAt: at("2026-12-01T10:00:00Z")},
		{ReportedAt: at("2026-12-01T10:00:30Z"), Healthy: true},
		{ReportedAt: at("2026-12-01T10:01:00Z")},
	}
	calls := 0
	poll := func(context.Context) (*desktoppam.Diagnosis, error) {
		d := answers[calls]
		calls++
		return d, nil
	}
	d, err := waitForReport(context.Background(), at("2026-12-01T10:00:00Z"), time.Millisecond, time.Second, poll)
	if err != nil || !d.Healthy || calls != 3 {
		t.Errorf("d=%+v err=%v calls=%d", d, err, calls)
	}
}

func TestWaitForReportWithNoEarlierReportTakesAnyReport(t *testing.T) {
	answers := []*desktoppam.Diagnosis{{}, {ReportedAt: at("2026-12-01T10:00:00Z"), Healthy: true}}
	calls := 0
	poll := func(context.Context) (*desktoppam.Diagnosis, error) { calls++; return answers[calls-1], nil }
	if d, err := waitForReport(context.Background(), nil, time.Millisecond, time.Second, poll); err != nil || !d.Healthy {
		t.Errorf("d=%+v err=%v", d, err)
	}
}

func TestWaitForReportGivesUp(t *testing.T) {
	poll := func(context.Context) (*desktoppam.Diagnosis, error) {
		return &desktoppam.Diagnosis{ReportedAt: at("2026-12-01T10:00:00Z")}, nil
	}
	start := time.Now()
	_, err := waitForReport(context.Background(), at("2026-12-01T10:00:00Z"), 5*time.Millisecond, 40*time.Millisecond, poll)
	if !errors.Is(err, errReportTimeout) || time.Since(start) > time.Second {
		t.Errorf("err=%v after %v", err, time.Since(start))
	}
}

func TestWaitForReportStopsOnAnError(t *testing.T) {
	boom := errors.New("refused")
	calls := 0
	poll := func(context.Context) (*desktoppam.Diagnosis, error) { calls++; return nil, boom }
	if _, err := waitForReport(context.Background(), nil, time.Millisecond, time.Second, poll); !errors.Is(err, boom) || calls != 1 {
		t.Errorf("err=%v calls=%d", err, calls)
	}
}

func TestWaitForReportHonoursCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	poll := func(context.Context) (*desktoppam.Diagnosis, error) {
		return &desktoppam.Diagnosis{ReportedAt: at("2026-12-01T10:00:00Z")}, nil
	}
	if _, err := waitForReport(ctx, at("2026-12-01T10:00:00Z"), time.Millisecond, time.Second, poll); !errors.Is(err, context.Canceled) {
		t.Errorf("err=%v", err)
	}
}
