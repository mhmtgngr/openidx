package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"

	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/diagnose"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/stepup"
)

// Port probes are bounded so that "why can't I connect" cannot be turned into
// a scanner: one answer per address is kept for probeCacheFor, and one person
// gets maxProbesPerUser fresh probes in probeWindow. Past that the rung reads
// "nobody looked", which is not a finding.
const (
	probeTimeout     = 2 * time.Second
	probeCacheFor    = 5 * time.Minute
	probeWindow      = 10 * time.Minute
	maxProbesPerUser = 20
)

// portProber says whether host:port takes a TCP connection. looked is false
// when the probe could not tell (the look was cut short, the name does not
// resolve): that is not an answer and is never reported or remembered as one.
type portProber func(ctx context.Context, host string, port int) (open, looked bool)

// assistProbes is the cache and the per-person budget of the port probe. The
// zero value is ready; probe is replaced in tests.
type assistProbes struct {
	mu      sync.Mutex
	probe   portProber
	results map[string]probeResult
	spent   map[string][]time.Time
}

type probeResult struct {
	open bool
	at   time.Time
}

func dialProbe(ctx context.Context, host string, port int) (bool, bool) {
	dctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	// The guard's dialer: the platform's own addresses are not looked at.
	conn, err := publishOutbound().DialContext(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
		return true, true
	}
	// The person went away mid-look: nothing was learned about the target.
	if ctx.Err() != nil {
		return false, false
	}
	// A name that does not resolve, or a refused address, was never dialed.
	if errors.Is(err, netutil.ErrDestinationNotAllowed) {
		return false, false
	}
	// Refused, timed out or unreachable: the target does not take the connection.
	return false, true
}

// look answers from the cache, or probes when the person still has budget. The
// second result is false when nobody looked.
func (p *assistProbes) look(ctx context.Context, userID, host string, port int) (bool, bool) {
	key := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
	now := time.Now()

	p.mu.Lock()
	if r, ok := p.results[key]; ok && now.Sub(r.at) < probeCacheFor {
		p.mu.Unlock()
		return r.open, true
	}
	recent := p.spent[userID][:0]
	for _, t := range p.spent[userID] {
		if now.Sub(t) < probeWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxProbesPerUser {
		p.spent[userID] = recent
		p.mu.Unlock()
		return false, false
	}
	if p.spent == nil {
		p.spent = map[string][]time.Time{}
	}
	p.spent[userID] = append(recent, now)
	probe := p.probe
	p.mu.Unlock()

	if probe == nil {
		probe = dialProbe
	}
	open, looked := probe(ctx, host, port) // outside the lock: it can take probeTimeout
	if !looked {
		return false, false // not an answer: nothing to remember, the look is still spent
	}

	p.mu.Lock()
	if p.results == nil {
		p.results = map[string]probeResult{}
	}
	p.results[key] = probeResult{open: open, at: now}
	p.mu.Unlock()
	return open, true
}

// dialedTypes are the entry types the broker opens a connection to and signs
// in on. A website entry is neither: it is an address handed to the browser.
var dialedTypes = map[string]bool{"rdp": true, "ssh": true, "vnc": true, "telnet": true}

// targetEvidence gathers what the ladder needs to know about one privileged
// entry: whether the person may connect and what each session still waits
// for, and whether the entry can be opened at all (an account to sign in with,
// a target that takes the connection). It asks the questions the launch asks
// (connectPamEntry) where it can; where it cannot — an external account's
// closed list and engagement, an enforced overlay-only rule, an entry reached
// over the overlay — it marks the answer Partial, so the rung reads "unknown"
// and never "pass".
//
// ok is false for an id that is not a privileged entry of this organization.
// The caller decides whether the person may see the entry at all (their map);
// this only answers about it, and it dials a target only for someone who may
// connect to it.
func (s *Service) targetEvidence(c *gin.Context, orgID, userID, nodeID string) (*diagnose.AccessFacts, *diagnose.ServiceFacts, bool, error) {
	return s.targetEvidenceProbing(c, orgID, userID, nodeID, true)
}

// targetAccess is targetEvidence without the target check: what the launch
// would decide about the person, and nothing that touches the network.
func (s *Service) targetAccess(c *gin.Context, orgID, userID, nodeID string) (*diagnose.AccessFacts, bool, error) {
	acc, _, ok, err := s.targetEvidenceProbing(c, orgID, userID, nodeID, false)
	return acc, ok, err
}

func (s *Service) targetEvidenceProbing(c *gin.Context, orgID, userID, nodeID string, probe bool) (*diagnose.AccessFacts, *diagnose.ServiceFacts, bool, error) {
	entryID, isPam := strings.CutPrefix(nodeID, "pam:")
	if !isPam {
		return nil, nil, false, nil
	}
	ctx := c.Request.Context()

	var typ, host, reach, username string
	var port int
	var asksApproval, asksModerator, hasSecret, hasLinked bool
	err := s.db.Pool.QueryRow(ctx, `
		SELECT e.entry_type, COALESCE(e.hostname, ''), COALESCE(e.port, 0), COALESCE(e.reach_mode, 'direct'),
		       COALESCE(e.username, ''), e.require_approval, e.require_moderator,
		       e.vault_secret_id IS NOT NULL, e.credential_entry_id IS NOT NULL
		  FROM pam_entries e
		 WHERE e.id::text = $1 AND e.org_id = $2`, entryID, orgID).
		Scan(&typ, &host, &port, &reach, &username, &asksApproval, &asksModerator, &hasSecret, &hasLinked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("entry: %w", err)
	}

	external, err := externalid.IsExternal(ctx, s.db.Pool, orgID, userID)
	if err != nil {
		return nil, nil, false, fmt.Errorf("external check: %w", err)
	}
	admin := !external && s.pamCallerIsAdmin(c)

	protocol := pamEntryTypeByName[typ].Protocol
	overlayOnly, _, _ := pamReachIsOverlayOnly(reach, protocol)
	acc := &diagnose.AccessFacts{
		Assigned:          admin,
		ModeratorRequired: asksModerator,
		// The device gate is asked of internal people only (refuseNoLiveDevice).
		DeviceTrustRequired: !external && s.pamDeviceGateEnforced(),
		// An external account's launch also passes a closed list, an
		// engagement and an overlay-only rule, and an enforced overlay rule
		// refuses a direct entry to anyone: none of that is judged here.
		Partial: external || (s.pamZTNAMode() == ztnaEnforce && !overlayOnly),
	}
	if !admin {
		acc.Assigned, err = s.pamEntryAllowed(ctx, orgID, entryID, userID, pamCallerRoles(c), "connect")
		if err != nil {
			return nil, nil, false, fmt.Errorf("grant: %w", err)
		}
		acc.ApprovalRequired = external || asksApproval || s.pamPolicyFor(ctx, orgID).RequireApprovalInternal
	}
	if mode := s.stepUpMode(); mode != stepup.ModeOff {
		caller := stepUpCaller(c)
		if caller.OrgID == "" {
			caller.OrgID = orgID
		}
		// Only a refusal fails the rung: under observe the launch goes through.
		acc.StepUpRequired = !stepup.Gate(ctx, s.db, mode, stepup.MaxAge(ctx, s.db, s.config.StepUpMaxAge), caller).Allowed
	}

	// A direct entry involves no overlay service, so the overlay's questions
	// are answered yes. An overlay entry's are not asked here, and say so.
	svc := &diagnose.ServiceFacts{Exists: true, HasTerminator: true, DialAllowed: true}
	if dialedTypes[typ] {
		svc.CredentialMissing = username == "" && !hasSecret && !hasLinked
		svc.Partial = true // until the target has been looked at
		if probe && acc.Assigned && reach == "direct" && host != "" && port > 0 {
			if open, looked := s.assistProbe.look(ctx, userID, host, port); looked {
				svc.PortOpen, svc.Partial = &open, false
			}
		}
	}
	return acc, svc, true, nil
}

// pamDeviceGateEnforced says whether a privileged launch is refused without a
// live, compliant device behind the person.
func (s *Service) pamDeviceGateEnforced() bool {
	return s.config != nil && strings.EqualFold(s.config.PAMDeviceGate, "enforce")
}
