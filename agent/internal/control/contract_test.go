package control

import (
	"encoding/json"
	"os"
	"testing"
)

// DeviceState reads two fields of the configuration that the agent's own loop
// does not. api/agent-v1/config-response.json is the message the server's
// contract test checks (internal/agent/contract_test.go).
func TestContractDeviceState(t *testing.T) {
	raw, err := os.ReadFile("../../../api/agent-v1/config-response.json")
	if err != nil {
		t.Fatal(err)
	}
	var got agentConfigState
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if want := (agentConfigState{EnrollmentStatus: "active", DeviceTrusted: true}); got != want {
		t.Errorf("read %+v, want %+v", got, want)
	}
}
