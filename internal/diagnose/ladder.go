package diagnose

// Stage is one rung of the ladder a connection climbs. The order is fixed:
// a rung means nothing until the ones under it hold (there is no point asking
// whether someone may use an application from a device with no network).
type Stage string

// The rungs, bottom first.
const (
	StageNetwork     Stage = "network"
	StageAgent       Stage = "agent"
	StageTunnel      Stage = "tunnel"
	StageDeviceTrust Stage = "device_trust"
	StagePerson      Stage = "person"
	StageEntitlement Stage = "entitlement"
	StageService     Stage = "service"
)

// Stages lists the rungs in ladder order.
func Stages() []Stage {
	return []Stage{StageNetwork, StageAgent, StageTunnel, StageDeviceTrust, StagePerson, StageEntitlement, StageService}
}

// StageState is what is known about one rung.
type StageState string

// The states. Unknown is "nothing was seen", which is never read as pass;
// skipped is "a rung below failed, so this one was not the question yet";
// advisory is "something is wrong here, and this place does not need it".
const (
	StatePass     StageState = "pass"
	StateFail     StageState = "fail"
	StateSkipped  StageState = "skipped"
	StateUnknown  StageState = "unknown"
	StateAdvisory StageState = "advisory"
)

// DeviceStages are the rungs about the person's device rather than about the
// place.
var DeviceStages = map[Stage]bool{StageNetwork: true, StageAgent: true, StageTunnel: true, StageDeviceTrust: true}

// Rung is one rung with what was found on it. Causes are listed even on a
// skipped rung: they are still true, they are just not the first thing to fix.
type Rung struct {
	Stage  Stage      `json:"stage"`
	State  StageState `json:"state"`
	Causes []string   `json:"causes,omitempty"`
}

// stageOf places every cause on its rung. UNKNOWN is on none: it is the
// absence of a finding, not a finding.
var stageOf = map[string]Stage{
	CauseClockSkew: StageNetwork, CauseDNSFail: StageNetwork, CauseTLSIntercepted: StageNetwork,
	CauseProxyBlock: StageNetwork, CauseNetworkBlocked: StageNetwork, CauseServerError: StageNetwork,
	CauseNoNetwork: StageNetwork, CauseNoInternet: StageNetwork, CauseCaptivePortal: StageNetwork,

	CauseNoDevice: StageAgent, CauseNotEnrolled: StageAgent, CauseAuthInvalid: StageAgent,
	CauseServiceNotRunning: StageAgent, CauseDeviceOffline: StageAgent,
	CauseIdentityExpired: StageAgent, CauseAgentOutdated: StageAgent,

	CauseTunnelNotInstalled: StageTunnel, CauseTunnelDown: StageTunnel, CauseDNSIntercepted: StageTunnel,

	CauseDeviceRevoked: StageDeviceTrust, CauseDeviceSuspended: StageDeviceTrust,
	CauseDevicePending: StageDeviceTrust, CausePostureFail: StageDeviceTrust,

	CauseStepUpRequired: StagePerson,

	CauseNotAssigned: StageEntitlement, CauseApprovalRequired: StageEntitlement,
	CauseModeratorRequired: StageEntitlement,

	CauseServiceNoTerminator: StageService, CausePolicyGap: StageService,
	CauseTargetPortClosed: StageService, CauseCredentialMissing: StageService,
}

// StageOf is the rung a cause belongs to, or "" for UNKNOWN and unknown codes.
func StageOf(code string) Stage { return stageOf[code] }

// ladder builds the rungs from the causes found (already in rank order) and
// from which parts of the evidence were there to judge each rung by.
func ladder(ev Evidence, bundle *Bundle, causes []Cause) []Rung {
	d, a := ev.Device, ev.Access
	judged := map[Stage]bool{
		StageNetwork: bundle != nil,
		StageAgent:   d != nil || bundle != nil,
		StageTunnel:  bundle != nil || (d != nil && d.Live && d.TunnelState != ""),
		StageDeviceTrust: d != nil &&
			(d.Compliant != nil || (a != nil && !a.DeviceTrustRequired)),
		StagePerson:      a != nil,
		StageEntitlement: a != nil && !a.Partial,
		StageService:     ev.Service != nil && !ev.Service.Partial,
	}
	found := map[Stage][]string{}
	for _, c := range causes {
		if st := StageOf(c.Code); st != "" {
			found[st] = append(found[st], c.Code)
		}
	}
	out := make([]Rung, 0, len(Stages()))
	failed := false
	for _, st := range Stages() {
		r := Rung{Stage: st, Causes: found[st]}
		switch {
		case failed:
			r.State = StateSkipped
		case len(r.Causes) > 0 && ev.DeviceNotNeeded && DeviceStages[st]:
			r.State = StateAdvisory
		case len(r.Causes) > 0:
			r.State, failed = StateFail, true
		case judged[st]:
			r.State = StatePass
		default:
			r.State = StateUnknown
		}
		out = append(out, r)
	}
	return out
}
