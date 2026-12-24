package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// "*" does not make the client IP the caller's to choose: with no trusted
// proxy, gin answers with the connecting peer.
func TestConfigureTrustedProxies_StarTakesTheConnectingPeer(t *testing.T) {
	before := trustedPeers.Load()
	t.Cleanup(func() { trustedPeers.Store(before) })
	t.Setenv("OIDX_TRUSTED_PROXIES", "*")
	router := gin.New()
	ConfigureTrustedProxies(router, zap.NewNop())
	var got string
	router.GET("/", func(c *gin.Context) { got = c.ClientIP() })
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "172.18.0.9:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	router.ServeHTTP(httptest.NewRecorder(), req)
	if got != "172.18.0.9" {
		t.Errorf("ClientIP = %q, want the connecting peer 172.18.0.9", got)
	}
}
