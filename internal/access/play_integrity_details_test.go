package access

import (
	"context"
	"testing"

	"go.uber.org/zap"
)

// A device chooses what it reports, so a play_integrity result may come without
// a details object. Writing the verdict into the missing map panicked and the
// whole report was lost.
func TestAPlayIntegrityResultWithoutDetailsIsRecorded(t *testing.T) {
	h := &AgentAPIHandler{logger: zap.NewNop()}

	bare := h.verifyPlayIntegrityResult(context.Background(), "agent-1",
		checkResult{CheckType: "play_integrity", Result: checkResultDetail{Status: "pass"}})
	if got := bare.Result.Details["verifier_status"]; got != "disabled" {
		t.Errorf("verifier_status = %v, want disabled", got)
	}

	// With details, what the device sent is kept and its token is not.
	full := h.verifyPlayIntegrityResult(context.Background(), "agent-1",
		checkResult{CheckType: "play_integrity", Result: checkResultDetail{
			Status: "pass", Details: map[string]interface{}{"nonce": "n", "token": "t"}}})
	if _, kept := full.Result.Details["token"]; kept || full.Result.Details["nonce"] != "n" {
		t.Errorf("details = %v, want the nonce and no token", full.Result.Details)
	}
}
