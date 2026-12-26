package access

import (
	"encoding/json"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDetailsJSONKeepsAQuoteInsideItsValue(t *testing.T) {
	const reason = `x","mode":"off`
	var got map[string]any
	if err := json.Unmarshal([]byte(detailsJSON(map[string]any{"reason": reason, "score": 7})), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["reason"] != reason {
		t.Fatalf("got %v", got)
	}
}

// The body limit exempts this route by name, so the name has to be the
// registered one.
func TestRecordingChunkRouteIsRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	(&RemoteSupportHandler{}).RegisterRemoteSupportAdminRoutes(r.Group("/api/v1/access"), nil, nil, nil)
	for _, route := range r.Routes() {
		if route.Method == "POST" && route.Path == RecordingChunkRoute {
			return
		}
	}
	t.Fatalf("%s is not registered", RecordingChunkRoute)
}
