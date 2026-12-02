package access

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access/posturevocab"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/diagnose"
)

// fallbackLiveness is how recent a report counts as "the device is there"
// when the deployment sets no liveness timeout.
const fallbackLiveness = 10 * time.Minute

// MyDiagnosis answers "why can't I connect" for one of the caller's devices.
type MyDiagnosis struct {
	// AgentID is the device the verdict is about; empty when the caller has
	// no enrolled device at all.
	AgentID string           `json:"agent_id,omitempty"`
	Verdict diagnose.Verdict `json:"verdict"`
	// BundleAt is when the device's own doctor last reported, when that
	// report was recent enough to be used.
	BundleAt *time.Time `json:"bundle_at,omitempty"`
	// ReportedAt is when the device last reported its checks (every half
	// minute or so). A page that asks the person to fix something waits for
	// a report newer than this one before it judges again.
	ReportedAt *time.Time `json:"reported_at,omitempty"`
	// DeviceName is the device's name as the person's devices page shows it,
	// when the agent is linked to a known device; empty otherwise. Never in
	// this answer's JSON: the diagnose_my_device tool hands this answer to a
	// model, and a device's name is a host name. The per-place answers add it
	// for the person's own panels (and leave it out for a model, forModel).
	DeviceName string `json:"-"`
	// BundleRequested says the device was just asked for a fresh report: the
	// same question in about half a minute gets a more exact answer.
	BundleRequested bool      `json:"bundle_requested,omitempty"`
	GeneratedAt     time.Time `json:"generated_at"`
	// AssistantAvailable says the organization has an assistant the page may
	// offer (set by the endpoint, not by the verdict code the tools share).
	AssistantAvailable bool `json:"assistant_available,omitempty"`
}

// handleMyDiagnose diagnoses one of the caller's own devices: the newest
// reporting one, or the one named in the body.
//
// The device set comes from collectUserDevices for the authenticated user.
// A named device outside that set is "not found", the same answer as a
// device that does not exist, so the endpoint cannot be used to learn about
// anyone else's.
func (s *Service) handleMyDiagnose(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID, _ := c.Get("user_id")
	uid, _ := userID.(string)
	if uid == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	var body struct {
		AgentID string `json:"agent_id"`
	}
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to parse body"})
			return
		}
	}

	devices, err := s.collectUserDevices(ctx, org.ID, uid)
	if err != nil {
		s.logger.Error("my diagnose: device lookup failed", zap.String("user_id", logsafe.Clean(uid)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to look up your devices"})
		return
	}
	out, err := s.myDiagnosis(ctx, org.ID, uid, body.AgentID, devices)
	switch {
	case errors.Is(err, errNoSuchDevice):
		s.logger.Warn("my diagnose: device is not the caller's",
			zap.String("user_id", logsafe.Clean(uid)), zap.String("agent_id", logsafe.Clean(body.AgentID)))
		c.JSON(http.StatusNotFound, gin.H{"error": "no such device"})
	case err != nil:
		s.logger.Error("my diagnose: evidence lookup failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to gather evidence"})
	default:
		if set, err := loadAgenticSettings(ctx, s.db, org.ID, s.agenticCap()); err == nil {
			out.AssistantAvailable = assistantAvailable(set)
		}
		c.JSON(http.StatusOK, out)
	}
}

// errNoSuchDevice is "not found" for a device outside the caller's set, the
// same answer as one that does not exist.
var errNoSuchDevice = errors.New("no such device")

// myDiagnosis is the verdict for one of the person's devices: the one named,
// or with no name the one that reported most recently. devices is the set
// collectUserDevices returned for this person, which is what keeps the
// answer to their own devices. The assistant's tools call it too, so a chat
// answer and the card on the page can never disagree.
func (s *Service) myDiagnosis(ctx context.Context, orgID, uid, agentID string, devices []UserDeviceEntry) (MyDiagnosis, error) {
	out, _, err := s.myDiagnosisFor(ctx, orgID, uid, agentID, devices, nil)
	return out, err
}

// myDiagnosisFor is myDiagnosis with a say in the evidence: about is called
// with the device's side already gathered and may add what is known about the
// thing the person wants to reach (the access decision, the service's side).
// It returns the evidence too, so one device's side can be judged against
// many targets without being gathered again.
func (s *Service) myDiagnosisFor(ctx context.Context, orgID, uid, agentID string, devices []UserDeviceEntry,
	about func(*diagnose.Evidence)) (MyDiagnosis, diagnose.Evidence, error) {
	device := pickDevice(devices, agentID)
	if agentID != "" && device == nil {
		return MyDiagnosis{}, diagnose.Evidence{}, errNoSuchDevice
	}
	now := time.Now().UTC()
	out := MyDiagnosis{GeneratedAt: now}
	ev := diagnose.Evidence{Now: now}
	if device != nil {
		out.AgentID = device.AgentID
		out.ReportedAt = device.LastReportAt
		out.DeviceName = deviceName(devices, device)
		ev.Device = s.deviceFacts(device, now)
		tunnelState, bundle, err := s.deviceDiagnosticState(ctx, orgID, device.AgentID)
		if err != nil {
			return MyDiagnosis{}, diagnose.Evidence{}, err
		}
		ev.Device.TunnelState = tunnelState
		ev.Bundle = bundle
		failed, err := s.failedPostureChecks(ctx, orgID, device.AgentID)
		if err != nil {
			return MyDiagnosis{}, diagnose.Evidence{}, err
		}
		ev.Device.FailedChecks = failed
	}
	if about != nil {
		about(&ev)
	}
	out.Verdict = diagnose.Evaluate(ev)
	if ev.Bundle != nil && !out.Verdict.BundleStale {
		at := ev.Bundle.CollectedAt
		out.BundleAt = &at
	}
	// A device that is there and has told us nothing recent is asked to look
	// at itself, so the next answer rests on more than the server's records.
	if device != nil && out.BundleAt == nil && ev.Device.Live && ev.Device.Status == diagnose.DeviceActive {
		out.BundleRequested = s.requestDeviceBundle(ctx, orgID, device.AgentID, uid)
	}
	return out, ev, nil
}

// requestDeviceBundle queues a "diagnose" command for a device unless one is
// already waiting, and reports whether one is now waiting. It is best
// effort: the diagnosis was already given, and a failure here only means the
// next answer is no better than this one.
func (s *Service) requestDeviceBundle(ctx context.Context, orgID, agentID, userID string) bool {
	var waiting int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM agent_commands
		 WHERE org_id = $1 AND agent_id = $2 AND status IN ('queued', 'delivered')`,
		orgID, agentID).Scan(&waiting); err != nil {
		s.logger.Warn("my diagnose: could not count waiting commands", zap.Error(err))
		return false
	}
	var diagnosing bool
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agent_commands
		                WHERE org_id = $1 AND agent_id = $2 AND kind = 'diagnose'
		                  AND status IN ('queued', 'delivered'))`,
		orgID, agentID).Scan(&diagnosing); err != nil {
		s.logger.Warn("my diagnose: could not look for a waiting diagnose", zap.Error(err))
		return false
	}
	if diagnosing {
		return true
	}
	if waiting >= maxQueuedCommandsPerAgent {
		return false
	}
	var createdBy interface{}
	if _, err := uuid.Parse(userID); err == nil {
		createdBy = userID
	}
	// A short life: an answer that arrives long after the person asked is
	// answering nobody.
	if _, err := s.db.Pool.Exec(ctx, `
		INSERT INTO agent_commands (org_id, agent_id, kind, args, reason, created_by, expires_at)
		VALUES ($1, $2, 'diagnose', '{}', 'asked by the device''s own user', $3::uuid, NOW() + INTERVAL '10 minutes')`,
		orgID, agentID, createdBy); err != nil {
		s.logger.Warn("my diagnose: could not queue a diagnose command", zap.Error(err))
		return false
	}
	return true
}

// pickDevice returns the caller's agent-backed device with this id, or, with
// no id, the one that reported most recently.
func pickDevice(devices []UserDeviceEntry, agentID string) *DeviceZiti {
	var best *DeviceZiti
	for i := range devices {
		z := devices[i].Ziti
		if z == nil || z.AgentID == "" {
			continue
		}
		if agentID != "" {
			if z.AgentID == agentID {
				return z
			}
			continue
		}
		if best == nil || reportedAfter(z, best) {
			best = z
		}
	}
	return best
}

// deviceName is the known device's name the agent is linked to, or "".
func deviceName(devices []UserDeviceEntry, device *DeviceZiti) string {
	for _, d := range devices {
		if d.Ziti == device && d.IAM != nil {
			return d.IAM.Name
		}
	}
	return ""
}

func reportedAfter(a, b *DeviceZiti) bool {
	if a.LastReportAt == nil {
		return false
	}
	return b.LastReportAt == nil || a.LastReportAt.After(*b.LastReportAt)
}

// deviceFacts is the fleet's record of a device, in the rule engine's terms.
func (s *Service) deviceFacts(z *DeviceZiti, now time.Time) *diagnose.DeviceFacts {
	f := &diagnose.DeviceFacts{CredentialRefused: z.CredentialRefused}
	switch z.Status {
	case agentStatusRevoked, agentStatusRetired:
		f.Status = diagnose.DeviceRevoked
	case "suspended":
		f.Status = diagnose.DeviceSuspended
	case "pending":
		f.Status = diagnose.DevicePending
	default:
		f.Status = z.Status
	}
	if z.Live != nil {
		f.Live = *z.Live
	} else {
		f.Live = z.LastReportAt != nil && now.Sub(*z.LastReportAt) <= fallbackLiveness
	}
	switch z.ComplianceStatus {
	case "compliant":
		ok := true
		f.Compliant = &ok
	case "non_compliant":
		ok := false
		f.Compliant = &ok
	}
	return f
}

// deviceDiagnosticState reads what only the fleet tables hold about a
// device: the tunnel state it last reported and its newest diagnostic bundle.
func (s *Service) deviceDiagnosticState(ctx context.Context, orgID, agentID string) (string, *diagnose.Bundle, error) {
	var tunnelState string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT COALESCE(tunnel_status->>'state', '') FROM enrolled_agents
		 WHERE org_id = $1 AND agent_id = $2`, orgID, agentID).Scan(&tunnelState)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	var doc []byte
	err = s.db.Pool.QueryRow(ctx, `
		SELECT bundle FROM agent_diagnostics
		 WHERE org_id = $1 AND agent_id = $2 AND expires_at > NOW()
		 ORDER BY created_at DESC, id DESC LIMIT 1`, orgID, agentID).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return tunnelState, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	bundle, err := diagnose.ParseBundle(doc)
	if err != nil {
		// A stored bundle this build no longer reads is not evidence, and not
		// a reason to refuse the question.
		s.logger.Warn("my diagnose: stored bundle does not parse", zap.Error(err))
		return tunnelState, nil, nil
	}
	return tunnelState, bundle, nil
}

// handleDecodeSupportCode turns the support code a user read out into the
// verdict it stands for. The code names failed checks and nothing else, so
// there is no device to look up and nothing tenant-specific in the answer.
func (s *Service) handleDecodeSupportCode(c *gin.Context) {
	var body struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code is required"})
		return
	}
	codes, err := diagnose.DecodeSupportCode(body.Code)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "that is not a valid support code; ask for it to be read again"})
		return
	}
	// The device exists (someone is holding it) and its record is unknown:
	// only what the code says is judged.
	verdict := diagnose.Evaluate(diagnose.Evidence{
		Bundle: diagnose.BundleFromCodes(codes),
		Device: &diagnose.DeviceFacts{Status: diagnose.DeviceActive, Live: true},
	})
	c.JSON(http.StatusOK, gin.H{"doctor_codes": codes, "verdict": verdict})
}

// knownPostureChecks are the check types the platform defines; a result under
// any other name is not said.
var knownPostureChecks = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range posturevocab.AgentChecks() {
		m[c.Type] = true
	}
	return m
}()

// failedPostureChecks is what the server acted on in a device's latest
// posture results: for each check its newest unexpired result, kept when the
// server revoked trust for it (blocking) or started a grace period (grace).
// Only the check's type and that state are returned: the device's own message
// and details, and the check's thresholds, are not.
func (s *Service) failedPostureChecks(ctx context.Context, orgID, agentID string) ([]diagnose.PostureCheck, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT check_type, COALESCE(enforcement_action, '') FROM (
			SELECT DISTINCT ON (check_type) check_type, enforcement_action
			  FROM agent_posture_results
			 WHERE org_id = $1 AND agent_id = $2 AND expires_at > NOW()
			 ORDER BY check_type, reported_at DESC
		) latest`, orgID, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []diagnose.PostureCheck
	for rows.Next() {
		var check, action string
		if err := rows.Scan(&check, &action); err != nil {
			return nil, err
		}
		if !knownPostureChecks[check] {
			continue
		}
		switch action {
		case "revoke":
			out = append(out, diagnose.PostureCheck{Check: check, State: diagnose.PostureBlocking})
		case "grace":
			out = append(out, diagnose.PostureCheck{Check: check, State: diagnose.PostureGrace})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].State != out[j].State {
			return out[i].State == diagnose.PostureBlocking
		}
		return out[i].Check < out[j].Check
	})
	return out, rows.Err()
}
