package access

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/netutil"
)

// A PAM ENTRY'S TARGET MUST NOT POINT AT THE PLATFORM.
//
// The broker's guacd, this service's own SSH client and, for an entry on the
// overlay, a router connect to the hostname an entry names, and whoever holds
// an edit grant types it in. It is judged as a published application's target
// is (publish_target_guard.go): when an entry is created, edited, imported or
// put on the overlay, and again when it is used, since a name can move and a
// stored entry may predate the judgement.

// pamTargetRefusal judges host and returns a *netutil.DestinationError when it
// may not be reached. overlay is an entry on the OpenZiti overlay: a name this
// service cannot look up is left to the routers that host the entry, unless it
// is one of the platform's by its spelling.
func pamTargetRefusal(ctx context.Context, host string, overlay bool) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	// guacd and a router read spellings such as 127.1 as addresses.
	if _, err := netip.ParseAddr(name); err != nil && (strings.ContainsAny(name, "/\\@[] \t\r\n") || looksNumeric(name)) {
		return &netutil.DestinationError{Host: host, Reason: "is not an address that can be connected"}
	}
	_, err := publishHostAddrs(ctx, host)
	var de *netutil.DestinationError
	if overlay && errors.As(err, &de) && de.Reason == publishUnresolved {
		refreshPublishRouterHosts()
		g := buildTargetGuard(publishRoutersRequired())
		if g.incomplete != "" {
			return &netutil.DestinationError{Host: host, Reason: "is " + publishUnverifiable}
		}
		if g.checkName("target", name) != nil {
			return &netutil.DestinationError{Host: host, Reason: "is " + publishReasonPlatform}
		}
		return nil
	}
	return err
}

// pamTargetFailure is pamTargetRefusal at the moment an entry is used.
func pamTargetFailure(ctx context.Context, host string, overlay bool) *pamLaunchFailure {
	err := pamTargetRefusal(ctx, host, overlay)
	if err == nil {
		return nil
	}
	status := http.StatusForbidden
	if publishUnverifiableRefusal(err) {
		status = http.StatusServiceUnavailable
	}
	return &pamLaunchFailure{status, "target_refused", "hostname: " + err.Error()}
}

// pamEntryTargetFailure judges every address an entry sends a session to: its
// hostname, and on direct reach its RDP gateway.
func pamEntryTargetFailure(ctx context.Context, entry *pamLaunchEntry) *pamLaunchFailure {
	overlay := entry.ReachMode == "ziti"
	if f := pamTargetFailure(ctx, entry.Hostname, overlay); f != nil {
		return f
	}
	if gw := pamGatewayHost(entry.Settings); !overlay && gw != "" {
		if f := pamTargetFailure(ctx, gw, false); f != nil {
			f.Message = "gateway " + f.Message
			return f
		}
	}
	return nil
}

// refuseEntryTarget answers and audits a launch of an entry whose target may
// not be reached. The launch paths ask it before an approval is spent.
func (s *Service) refuseEntryTarget(c *gin.Context, entry *pamLaunchEntry, userID string) bool {
	f := pamEntryTargetFailure(c.Request.Context(), entry)
	if f == nil {
		return false
	}
	s.logAuditEvent(c, "pam.launch_denied", entry.ID, "pam_entry", map[string]interface{}{
		"entry_id": entry.ID, "user_id": userID, "code": f.Code,
	})
	f.writeJSON(c)
	return true
}
