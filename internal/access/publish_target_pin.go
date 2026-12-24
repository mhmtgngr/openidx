package access

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/netutil"
)

// publishUnresolved is netutil's reason for a name that did not resolve.
const publishUnresolved = "could not be resolved"

// A TARGET IS JUDGED WHEN IT IS SAVED, AND WRITTEN OUT AS THE ADDRESS IT WAS
// JUDGED AT.
//
// The publish guard (publish_target_guard.go) judges the connections the access
// service makes. Two things are left to this file. Every address field is judged
// when it is saved, so that a target naming the platform is refused then and not
// only when it fails to open. And where another component makes the connection
// -- a router reading host.v1, the hop gateway's nginx, the edge -- the access
// service writes it an address it has judged, never a name it would resolve for
// itself. For a route that address is the one judged at save (target_pin), so a
// name that later moves to the platform is not followed; a new address takes
// effect when the route is saved again.

// publishTargetHost returns the host a target names, reading it as the
// components that dial it do (parseHostPort: no scheme means http).
func publishTargetHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	host, _ := parseHostPort(raw)
	if u, err := url.Parse(raw); err == nil && u.Host != "" && u.Hostname() != host {
		host = ""
	}
	if host == "" {
		return "", &netutil.DestinationError{Host: raw, Reason: "is not an address that can be connected"}
	}
	return host, nil
}

func normalizeTargetHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// publishHostAddrs judges a host and returns the addresses it may be reached at.
func publishHostAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	return publishOutbound().Addrs(ctx, strings.TrimSpace(host))
}

// preferredAddr is the address written out for a name: the first IPv4 one, in a
// stable order, else the first IPv6 one.
func preferredAddr(addrs []netip.Addr) netip.Addr {
	sorted := slices.Clone(addrs)
	for i := range sorted {
		sorted[i] = sorted[i].Unmap()
	}
	slices.SortFunc(sorted, netip.Addr.Compare) // IPv4 sorts before IPv6
	return sorted[0]
}

// pinForHost judges host and returns the pin to store with a route: "<host>
// <address>" for a name, "" for an address literal.
func pinForHost(ctx context.Context, host string) (string, error) {
	addrs, err := publishHostAddrs(ctx, host)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", nil
	}
	return normalizeTargetHost(host) + " " + preferredAddr(addrs).String(), nil
}

// judgePublishTarget judges a target URL as it is saved and returns its pin.
func judgePublishTarget(ctx context.Context, raw string) (string, error) {
	host, err := publishTargetHost(raw)
	if err != nil {
		return "", err
	}
	return pinForHost(ctx, host)
}

// emitAddress returns the address another component is told to dial for host:
// the pinned address when pin is for this host, else one of the addresses the
// name has now. Either is judged again, since the platform's own addresses can
// change. A refusal names the host and never the address.
func emitAddress(ctx context.Context, host, pin string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", &netutil.DestinationError{Host: `""`, Reason: "is not an address that can be connected"}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if _, err := publishHostAddrs(ctx, host); err != nil {
			return "", err
		}
		return a.Unmap().String(), nil
	}
	if name, pinned, ok := strings.Cut(pin, " "); ok && name == normalizeTargetHost(host) {
		if r := publishClassifyHost(host); r != "" {
			return "", &netutil.DestinationError{Host: host, Reason: "is " + r}
		}
		a, err := netip.ParseAddr(pinned)
		if err != nil {
			return "", &netutil.DestinationError{Host: host, Reason: "has an unreadable pinned address"}
		}
		if _, err := publishHostAddrs(ctx, pinned); err != nil {
			var de *netutil.DestinationError
			if errors.As(err, &de) {
				return "", &netutil.DestinationError{Host: host, Reason: "resolves to " + strings.TrimPrefix(de.Reason, "is ")}
			}
			return "", err
		}
		return a.Unmap().String(), nil
	}
	addrs, err := publishHostAddrs(ctx, host)
	if err != nil {
		return "", err
	}
	return preferredAddr(addrs).String(), nil
}

// emitTargetURL is raw with its host replaced by the address emitAddress gives,
// for configuration that takes a URL. The port is kept as written.
func emitTargetURL(ctx context.Context, raw, pin string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", &netutil.DestinationError{Host: raw, Reason: "is not an address that can be connected"}
	}
	addr, err := emitAddress(ctx, u.Hostname(), pin)
	if err != nil {
		return "", err
	}
	switch port := u.Port(); {
	case port != "":
		u.Host = net.JoinHostPort(addr, port)
	case strings.Contains(addr, ":"):
		u.Host = "[" + addr + "]"
	default:
		u.Host = addr
	}
	return u.String(), nil
}

// publishUnverifiableRefusal reports whether err says the guard could not judge,
// as opposed to having refused the address.
func publishUnverifiableRefusal(err error) bool {
	var de *netutil.DestinationError
	return errors.As(err, &de) && strings.Contains(de.Reason, publishUnverifiable)
}

// publishUnjudgedRefusal reports whether err says the target was not checked:
// the guard could not judge, or the name could not be looked up. Neither says
// the address is one that is refused.
func publishUnjudgedRefusal(err error) bool {
	var de *netutil.DestinationError
	return publishUnverifiableRefusal(err) ||
		errors.As(err, &de) && de.Reason == publishUnresolved
}

// answerTargetRefused writes the answer for a refused address and reports
// whether err was one: 400, or 503 while the guard cannot judge.
func answerTargetRefused(c *gin.Context, field string, err error) bool {
	var de *netutil.DestinationError
	if !errors.As(err, &de) {
		return false
	}
	status := http.StatusBadRequest
	if publishUnverifiableRefusal(err) {
		status = http.StatusServiceUnavailable
	}
	c.JSON(status, gin.H{"error": field + ": " + de.Error(), "code": "target_refused"})
	return true
}

// refusedJudgement answers the request when the judgement of an address did
// not succeed, and reports whether it did. A failure the guard did not name as
// a refusal is answered 503 as well: an address that could not be judged is
// not saved. The guard returns only refusals today; this holds the callers to
// that if it ever returns anything else.
func refusedJudgement(c *gin.Context, field string, err error) bool {
	if err == nil {
		return false
	}
	if answerTargetRefused(c, field, err) {
		return true
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": field + ": the address could not be checked", "code": "target_refused"})
	return true
}

// refusedTargetURL judges a URL field that must be http or https; "" is
// accepted. It answers the request and reports true when the field is refused.
func refusedTargetURL(c *gin.Context, field, raw string) bool {
	if raw == "" {
		return false
	}
	return refusedJudgement(c, field, publishOutbound().CheckURL(c.Request.Context(), raw))
}

// refusedTargetHost judges a bare host field; "" is accepted. It answers the
// request and reports true when the field is refused.
func refusedTargetHost(c *gin.Context, field, host string) bool {
	if host == "" {
		return false
	}
	_, err := publishHostAddrs(c.Request.Context(), host)
	return refusedJudgement(c, field, err)
}
