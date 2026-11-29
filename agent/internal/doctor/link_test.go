package doctor

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The doctor tells "no network at all", "a network but no internet" and "a
// sign-in page" apart from "only the server is unreachable", from what the
// operating system says, before it blames the server's address or port.
func TestRunTellsTheNetworkApart(t *testing.T) {
	up := func(internet string) LinkState { return LinkState{Network: NetworkUp, Internet: internet} }
	cases := []struct {
		name   string
		probes fakeProbes
		want   map[string][2]string
	}{
		{"no network skips every server check", fakeProbes{link: LinkState{Network: NetworkDown}},
			map[string][2]string{CheckLink: {"fail", CodeNoNetwork}, CheckDNS: {"skipped", ""}, CheckTCP: {"skipped", ""},
				CheckTLS: {"skipped", ""}, CheckHTTP: {"skipped", ""}, CheckClock: {"skipped", ""}}},
		{"a sign-in page is said even when the server answers", fakeProbes{link: up(InternetPortal)},
			map[string][2]string{CheckLink: {"fail", CodeCaptivePortal}, CheckHTTP: {"pass", ""}}},
		{"no internet and no server", fakeProbes{link: up(InternetNone), httpErr: errors.New("reset"), dialErr: errors.New("refused")},
			map[string][2]string{CheckLink: {"fail", CodeNoInternet}, CheckTCP: {"fail", CodeTCPBlocked}}},
		{"no internet but the server answers (an internal server)", fakeProbes{link: up(InternetNone)},
			map[string][2]string{CheckLink: {"pass", ""}, CheckHTTP: {"pass", ""}}},
		{"internet works, only the server is blocked", fakeProbes{link: up(InternetFull), dialErr: errors.New("refused")},
			map[string][2]string{CheckLink: {"pass", ""}, CheckTCP: {"fail", CodeTCPBlocked}}},
		{"nothing known about the network", fakeProbes{},
			map[string][2]string{CheckLink: {"skipped", ""}, CheckHTTP: {"pass", ""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := Run(context.Background(), healthyInputs(), tc.probes, Options{})
			assertOrder(t, b)
			for id, w := range tc.want {
				wantCheck(t, b, id, CheckStatus(w[0]), w[1])
			}
		})
	}
	b := Run(context.Background(), healthyInputs(), fakeProbes{link: up(InternetFull), dialErr: errors.New("refused")}, Options{})
	for _, c := range b.Checks {
		if c.ID == CheckLink && !strings.Contains(c.Detail, "internet works") {
			t.Errorf("a working internet is not noted for the hint: %q", c.Detail)
		}
	}
}

func TestParseNMConnectivity(t *testing.T) {
	for in, want := range map[string]string{
		"full\n": InternetFull, "limited\n": InternetNone, "none": InternetNone,
		"portal\n": InternetPortal, "unknown\n": "", "": "", "garbage": "",
	} {
		if got := parseNMConnectivity(in); got != want {
			t.Errorf("parseNMConnectivity(%q) = %q, want %q", in, got, want)
		}
	}
}

// Windows lists one connectivity value per connected network; the best one
// decides.
func TestParseWindowsConnectivity(t *testing.T) {
	for in, want := range map[string]LinkState{
		"Internet\r\n":                 {Network: NetworkUp, Internet: InternetFull},
		"LocalNetwork\r\nInternet\r\n": {Network: NetworkUp, Internet: InternetFull},
		"LocalNetwork\r\n":             {Network: NetworkUp, Internet: InternetNone},
		"NoTraffic\r\n":                {Network: NetworkUp, Internet: InternetNone},
		"Disconnected\r\n":             {Network: NetworkDown},
		"":                             {Network: NetworkDown},
		"Something new\r\n":            {Network: NetworkUp},
	} {
		if got := parseWindowsConnectivity(in); got != want {
			t.Errorf("parseWindowsConnectivity(%q) = %+v, want %+v", in, got, want)
		}
	}
}
