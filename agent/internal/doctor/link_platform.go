package doctor

import (
	"context"
	"strings"
)

// LinkFromPlatform is the network state from a platform's own connectivity
// report, as a phone app reads it (Android's ConnectivityManager: an active
// network, NET_CAPABILITY_INTERNET, _VALIDATED and _CAPTIVE_PORTAL). The
// platform ran its own check; the doctor sends nothing to find out.
func LinkFromPlatform(connected, internet, validated, captivePortal bool) LinkState {
	switch {
	case !connected:
		return LinkState{Network: NetworkDown}
	case captivePortal:
		return LinkState{Network: NetworkUp, Internet: InternetPortal}
	case internet && validated:
		return LinkState{Network: NetworkUp, Internet: InternetFull}
	default:
		// Connected, but the platform could not reach the internet through
		// it (or it is a local-only network). linkAfterServer still blames
		// this only when the server cannot be reached either.
		return LinkState{Network: NetworkUp, Internet: InternetNone}
	}
}

// ParsePlatformLink reads the facts a phone hands over as one string: the
// words "connected", "internet", "validated" and "captive_portal" it saw for
// the active network, comma-separated; "offline" when there is none; empty
// when it could not read them, which leaves the doctor's own answer. Words
// it does not know are ignored.
func ParsePlatformLink(s string) LinkState {
	if strings.TrimSpace(s) == "" {
		return LinkState{}
	}
	saw := map[string]bool{}
	for _, w := range strings.Split(s, ",") {
		saw[strings.TrimSpace(w)] = true
	}
	return LinkFromPlatform(saw["connected"], saw["internet"], saw["validated"], saw["captive_portal"])
}

// WithLink is p, except that Link answers with what the platform said. An
// empty LinkState (the platform said nothing) leaves p's own answer.
func WithLink(p Probes, said LinkState) Probes {
	if said == (LinkState{}) {
		return p
	}
	return platformLink{Probes: p, said: said}
}

type platformLink struct {
	Probes
	said LinkState
}

func (l platformLink) Link(context.Context) LinkState { return l.said }
