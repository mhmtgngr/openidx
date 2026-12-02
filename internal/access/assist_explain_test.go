package access

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// The device's name is for the person's own page and tray; a model explains
// the ladder without it, as it never sees host names under masking.
func TestExplainForModelLeavesOutTheDeviceName(t *testing.T) {
	one := forModel(gin.H{"target": gin.H{"id": "pam:e1", "name": "PRTG"}, "agent_id": "a1", "device_name": "ADA-LAPTOP"})
	group := forModel(gin.H{"device": gin.H{"agent_id": "a1", "device_name": "ADA-LAPTOP", "ladder": []any{}}, "targets": []any{}})
	for _, out := range []gin.H{one, group} {
		if s := jsonString(t, out); strings.Contains(s, "ADA-LAPTOP") || strings.Contains(s, "device_name") {
			t.Errorf("model sees the device name: %s", s)
		}
	}
	if one["agent_id"] != "a1" || group["device"].(gin.H)["agent_id"] != "a1" {
		t.Errorf("the rest must stay: %v %v", one, group)
	}
}

func jsonString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
