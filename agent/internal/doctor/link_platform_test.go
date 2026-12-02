package doctor

import (
	"context"
	"testing"
)

// A phone has no nmcli and no Get-NetConnectionProfile; the app reads the
// platform's own connectivity (Android's ConnectivityManager) and hands the
// doctor four plain facts. They mean the same as the desktop's answers.
func TestLinkFromPlatform(t *testing.T) {
	cases := []struct {
		name                                   string
		connected, internet, validated, portal bool
		want                                   LinkState
	}{
		{"no active network", false, false, false, false, LinkState{Network: NetworkDown}},
		{"no active network, whatever else it says", false, true, true, false, LinkState{Network: NetworkDown}},
		{"a sign-in page holds the way out", true, true, false, true, LinkState{Network: NetworkUp, Internet: InternetPortal}},
		{"the platform reached the internet", true, true, true, false, LinkState{Network: NetworkUp, Internet: InternetFull}},
		{"a network that does not reach the internet", true, true, false, false, LinkState{Network: NetworkUp, Internet: InternetNone}},
		{"a local-only network", true, false, false, false, LinkState{Network: NetworkUp, Internet: InternetNone}},
	}
	for _, tc := range cases {
		if got := LinkFromPlatform(tc.connected, tc.internet, tc.validated, tc.portal); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestWithLinkAnswersWithThePlatformsWord(t *testing.T) {
	base := fakeProbes{link: LinkState{Network: NetworkUp, Internet: InternetFull}}
	said := LinkState{Network: NetworkUp, Internet: InternetPortal}
	p := WithLink(base, said)
	if got := p.Link(context.Background()); got != said {
		t.Errorf("Link = %+v, want the platform's %+v", got, said)
	}
	if !p.Now().Equal(testNow) {
		t.Errorf("the other probes are the same: Now = %v", p.Now())
	}
	// A platform that said nothing leaves the device's own answer.
	if got := WithLink(base, LinkState{}).Link(context.Background()); got != base.link {
		t.Errorf("empty platform word: %+v", got)
	}
}

// The phone hands the facts over as one string (gomobile carries strings):
// the capability words it saw, "offline" with no active network, or nothing
// when it could not read them.
func TestParsePlatformLink(t *testing.T) {
	cases := map[string]LinkState{
		"":                                  {},
		"offline":                           {Network: NetworkDown},
		"connected,internet,validated":      {Network: NetworkUp, Internet: InternetFull},
		"connected,internet,captive_portal": {Network: NetworkUp, Internet: InternetPortal},
		"connected,internet":                {Network: NetworkUp, Internet: InternetNone},
		" connected , internet , validated , new": {Network: NetworkUp, Internet: InternetFull},
	}
	for in, want := range cases {
		if got := ParsePlatformLink(in); got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
}
