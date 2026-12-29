package doctor

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type fakeAppOverlay struct {
	auth, dial  error
	permissions []string
	found       bool
	terminators int
	closed      bool
}

func (f *fakeAppOverlay) Authenticate() error { return f.auth }
func (f *fakeAppOverlay) Service(string) ([]string, bool, error) {
	return f.permissions, f.found, nil
}
func (f *fakeAppOverlay) Terminators(string) (int, error) { return f.terminators, nil }
func (f *fakeAppOverlay) Dial(string) error               { return f.dial }
func (f *fakeAppOverlay) Close()                          { f.closed = true }

func TestTraceAppStopsAtTheFirstFailingStep(t *testing.T) {
	good := func() *fakeAppOverlay {
		return &fakeAppOverlay{permissions: []string{"Dial"}, found: true, terminators: 1}
	}
	refused := errors.New("refused")
	for _, tc := range []struct {
		name    string
		breakIt func(*fakeAppOverlay)
		step    string
		code    string
	}{
		{"all the way through", func(*fakeAppOverlay) {}, "", ""},
		{"the controller refuses", func(f *fakeAppOverlay) { f.auth = refused }, AppStepController, "APP_CONTROLLER_REFUSED"},
		{"the service is not visible", func(f *fakeAppOverlay) { f.found = false }, AppStepService, "APP_SERVICE_INVISIBLE"},
		{"seen but bind only", func(f *fakeAppOverlay) { f.permissions = []string{"Bind"} }, AppStepPolicy, "APP_DIAL_NOT_ALLOWED"},
		{"nothing serves it", func(f *fakeAppOverlay) { f.terminators = 0 }, AppStepTerminator, "APP_NO_TERMINATOR"},
		{"no router is reached", func(f *fakeAppOverlay) { f.dial = fmt.Errorf("%w: timed out", ErrNoRouter) }, AppStepConnect, "APP_NO_ROUTER"},
		{"the connection fails", func(f *fakeAppOverlay) { f.dial = refused }, AppStepConnect, "APP_CONNECT_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := good()
			tc.breakIt(o)
			trace := TraceApp("payroll", func() (AppOverlay, error) { return o, nil })
			if len(trace.Steps) != 6 || !o.closed {
				t.Fatalf("steps = %d, closed = %v", len(trace.Steps), o.closed)
			}
			if trace.Failed() != (tc.step != "") {
				t.Fatalf("Failed() = %v: %+v", trace.Failed(), trace.Steps)
			}
			after := false
			for _, s := range trace.Steps {
				want := StatusPass
				switch {
				case after:
					want = StatusSkipped
				case s.ID == tc.step:
					want, after = StatusFail, true
					if s.Code != tc.code {
						t.Errorf("%s code = %q, want %q", s.ID, s.Code, tc.code)
					}
				}
				if s.Status != want {
					t.Errorf("%s = %s, want %s", s.ID, s.Status, want)
				}
			}
		})
	}
}

func TestTraceAppWithoutAUsableIdentity(t *testing.T) {
	for err, code := range map[error]string{
		ErrIdentityProtected:       "APP_IDENTITY_PROTECTED",
		errors.New("no such file"): "APP_IDENTITY_UNUSABLE",
	} {
		trace := TraceApp("payroll", func() (AppOverlay, error) { return nil, err })
		if got := trace.Steps[0]; got.Status != StatusFail || got.Code != code || !trace.Failed() {
			t.Errorf("identity step = %+v, want %s", got, code)
		}
		if trace.Steps[1].Status != StatusSkipped {
			t.Errorf("a step ran without an identity: %+v", trace.Steps[1])
		}
	}
}

func TestEveryAppTraceCodeHasWordsInBothLanguages(t *testing.T) {
	en, tr := appTexts[LangEN], appTexts[LangTR]
	if len(en.codes) != len(tr.codes) || len(en.steps) != len(tr.steps) {
		t.Fatalf("English and Turkish differ in size")
	}
	for code, words := range en.codes {
		if words[0] == "" || tr.codes[code][0] == "" || tr.codes[code][1] == "" {
			t.Errorf("%s has no words", code)
		}
	}
	var out bytes.Buffer
	RenderApp(&out, TraceApp("payroll", func() (AppOverlay, error) { return &fakeAppOverlay{}, nil }), LangTR)
	if !strings.Contains(out.String(), tr.codes["APP_SERVICE_INVISIBLE"][0]) || strings.Contains(out.String(), tr.healthy) {
		t.Errorf("rendered:\n%s", out.String())
	}
}
