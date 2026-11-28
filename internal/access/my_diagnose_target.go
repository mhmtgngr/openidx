package access

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/connectassist"
	"github.com/openidx/openidx/internal/diagnose"
	"github.com/openidx/openidx/internal/externalid"
)

// maxGroupTargets is how many places of one folder a single answer judges.
const maxGroupTargets = 50

// deviceStages are the rungs that are about the device and not about any one
// place: they are judged once, however many places are asked about.
var deviceStages = map[diagnose.Stage]bool{
	diagnose.StageNetwork: true, diagnose.StageAgent: true,
	diagnose.StageTunnel: true, diagnose.StageDeviceTrust: true,
}

type diagnosedTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// FirstFailingStage is the rung to fix first; "" when none fails.
	FirstFailingStage diagnose.Stage `json:"first_failing_stage"`
	Causes            []string       `json:"causes"`
}

// firstFailing is the first rung of a ladder that fails, or "".
func firstFailing(ladder []diagnose.Rung) diagnose.Stage {
	for _, r := range ladder {
		if r.State == diagnose.StateFail {
			return r.Stage
		}
	}
	return ""
}

// handleMyDiagnoseTarget — POST /my/diagnose/target (any signed-in person).
// Walks the ladder for one place on the caller's map, or for every place in
// one of its folders: the device's rungs once, then the person's, the
// entitlement's and the service's for each place.
//
// The place or folder must be on the caller's own map; anything else, whether
// it exists or not, is "no such destination".
func (s *Service) handleMyDiagnoseTarget(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	var body struct {
		Target  string   `json:"target"`
		Group   []string `json:"group"`
		AgentID string   `json:"agent_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (body.Target == "") == (len(body.Group) == 0) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name one target or one group"})
		return
	}
	notFound := func() { c.JSON(http.StatusNotFound, gin.H{"error": "no such destination"}) }

	m, err := s.assistMap(c, org.ID, userID)
	if err != nil {
		s.logger.Error("diagnose target: map failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load your destinations"})
		return
	}
	var targets []connectassist.Node
	for _, n := range m.Nodes {
		if body.Target != "" && n.ID == body.Target {
			targets = append(targets, n)
		}
		if body.Target == "" && underPath(n.Group, body.Group) {
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		notFound()
		return
	}

	devices, err := s.collectUserDevices(ctx, org.ID, userID)
	if err != nil {
		s.logger.Error("diagnose target: device lookup failed", zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to look up your devices"})
		return
	}
	// about adds what is known of one place to the device's evidence.
	var evidenceErr error
	external, err := externalid.IsExternal(ctx, s.db.Pool, org.ID, userID)
	if err != nil {
		s.logger.Error("diagnose target: external check failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to gather evidence"})
		return
	}
	about := func(n connectassist.Node) func(*diagnose.Evidence) {
		return func(ev *diagnose.Evidence) {
			ev.DeviceNotNeeded = !s.placeNeedsDevice(n, external)
			acc, svc, ok, err := s.targetEvidence(c, org.ID, userID, n.ID)
			if err != nil {
				evidenceErr = err
				return
			}
			if ok {
				ev.Access, ev.Service = acc, svc
			}
		}
	}
	fail := func(err error) bool {
		switch {
		case errors.Is(err, errNoSuchDevice):
			c.JSON(http.StatusNotFound, gin.H{"error": "no such device"})
		case err != nil:
			s.logger.Error("diagnose target: evidence failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to gather evidence"})
		default:
			return false
		}
		return true
	}

	if body.Target != "" {
		n := targets[0]
		out, _, err := s.myDiagnosisFor(ctx, org.ID, userID, body.AgentID, devices, about(n))
		if err == nil {
			err = evidenceErr
		}
		if fail(err) {
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"target":              gin.H{"id": n.ID, "name": n.Name},
			"verdict":             out.Verdict,
			"first_failing_stage": firstFailing(out.Verdict.Ladder),
			"bundle_requested":    out.BundleRequested,
			"agent_id":            out.AgentID,
		})
		return
	}

	// A folder: the device's side once, judged as a single place would judge
	// it: a device that fails posture fails the rung only when a privileged
	// launch asks for a trusted device, and never for an external account.
	trust := &diagnose.AccessFacts{DeviceTrustRequired: !external && s.pamDeviceGateEnforced()}
	dev, ev, err := s.myDiagnosisFor(ctx, org.ID, userID, body.AgentID, devices,
		func(ev *diagnose.Evidence) { ev.Access = trust })
	if fail(err) {
		return
	}
	ev.Access = nil // each place brings its own decision
	deviceLadder := make([]diagnose.Rung, 0, len(deviceStages))
	deviceFails := false
	for _, r := range dev.Verdict.Ladder {
		if deviceStages[r.Stage] {
			deviceLadder = append(deviceLadder, r)
			deviceFails = deviceFails || r.State == diagnose.StateFail
		}
	}
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	ready := 0
	for _, n := range targets {
		if n.Status == statusReady {
			ready++
		}
	}
	group := gin.H{"path": body.Group, "count": len(targets), "ready": ready, "truncated": len(targets) > maxGroupTargets}
	if len(targets) > maxGroupTargets {
		targets = targets[:maxGroupTargets]
	}
	// A device that cannot get there makes the answer the same for every place
	// that needs it: when every place of the folder does, show that one answer
	// and not a list repeating it. A place that opens without the device is
	// judged on its own either way.
	everyNeedsDevice := true
	for _, n := range targets {
		if !s.placeNeedsDevice(n, external) {
			everyNeedsDevice = false
			break
		}
	}
	judged := []diagnosedTarget{}
	if !deviceFails || !everyNeedsDevice {
		for _, n := range targets {
			one := ev
			about(n)(&one)
			if fail(evidenceErr) {
				return
			}
			v := diagnose.Evaluate(one)
			t := diagnosedTarget{ID: n.ID, Name: n.Name, FirstFailingStage: firstFailing(v.Ladder), Causes: []string{}}
			for _, cause := range v.Causes {
				if !deviceStages[diagnose.StageOf(cause.Code)] && cause.Code != diagnose.CauseUnknown {
					t.Causes = append(t.Causes, cause.Code)
				}
			}
			judged = append(judged, t)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"group":            group,
		"device":           gin.H{"ladder": deviceLadder, "agent_id": dev.AgentID},
		"targets":          judged,
		"bundle_requested": dev.BundleRequested,
	})
}

// underPath says whether a place's folder path is path or lies under it.
func underPath(group, path []string) bool {
	if len(path) == 0 || len(group) < len(path) {
		return false
	}
	for i := range path {
		if group[i] != path[i] {
			return false
		}
	}
	return true
}

// placeNeedsDevice says whether a place opens only through the person's own
// device. A dark application does (it is reached through the agent's tunnel);
// a privileged entry does only when the device gate enforces, and never for an
// external account (refuseNoLiveDevice); a browser application or a link does
// not.
func (s *Service) placeNeedsDevice(n connectassist.Node, external bool) bool {
	switch {
	case n.Reach == reachAgent:
		return true
	case strings.HasPrefix(n.ID, "pam:"):
		return !external && s.pamDeviceGateEnforced()
	}
	return false
}
