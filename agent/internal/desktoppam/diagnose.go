package desktoppam

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Rung is one step of the server's diagnosis ladder (network, agent, tunnel,
// device_trust, person, entitlement, service) and how it came out: pass,
// fail, skipped, unknown or advisory.
type Rung struct {
	Stage  string   `json:"stage"`
	State  string   `json:"state"`
	Causes []string `json:"causes,omitempty"`
}

// Diagnosis is the server's answer to "why does this not open?". Every field
// is a code or a time; the tray words them itself.
type Diagnosis struct {
	// Name is the place's name from the person's own map ("" for a device).
	Name    string
	Ladder  []Rung
	Causes  []string
	Healthy bool
	// ReportedAt is when the device last reported its checks.
	ReportedAt *time.Time
}

type diagnosisWire struct {
	Target struct {
		Name string `json:"name"`
	} `json:"target"`
	Verdict struct {
		Healthy bool `json:"healthy"`
		Causes  []struct {
			Code string `json:"code"`
		} `json:"causes"`
		Ladder []Rung `json:"ladder"`
	} `json:"verdict"`
	ReportedAt *time.Time `json:"reported_at"`
}

func (w diagnosisWire) diagnosis() *Diagnosis {
	d := &Diagnosis{Name: w.Target.Name, Ladder: w.Verdict.Ladder, Healthy: w.Verdict.Healthy, ReportedAt: w.ReportedAt}
	for _, c := range w.Verdict.Causes {
		d.Causes = append(d.Causes, c.Code)
	}
	return d
}

// DiagnoseTarget asks the server why a PAM entry does not open, judged for
// this device. A refusal comes back as an error (ErrNotSignedIn for a 401).
func DiagnoseTarget(ctx context.Context, serverURL, token, entryID, agentID string) (*Diagnosis, error) {
	return diagnose(ctx, serverURL+"/api/v1/access/my/diagnose/target", token,
		map[string]string{"target": "pam:" + entryID, "agent_id": agentID})
}

// DiagnoseDevice asks the server about this device alone.
func DiagnoseDevice(ctx context.Context, serverURL, token, agentID string) (*Diagnosis, error) {
	return diagnose(ctx, serverURL+"/api/v1/access/my/diagnose", token, map[string]string{"agent_id": agentID})
}

func diagnose(ctx context.Context, url, token string, req map[string]string) (*Diagnosis, error) {
	body, _ := json.Marshal(req)
	var w diagnosisWire
	if err := doJSON(ctx, http.MethodPost, url, token, body, &w); err != nil {
		return nil, classify(err)
	}
	return w.diagnosis(), nil
}
