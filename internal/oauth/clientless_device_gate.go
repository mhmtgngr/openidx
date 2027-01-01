package oauth

import (
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// clientlessDeviceGateAllows is the device-trust rule for the clientless
// (BrowZer) client where a code is minted (assignmentGateAllows), so it binds
// every way of getting one: any sign-in method, and an existing browser session
// that was opened through another client. The device is judged from the request
// that asks for the code, and an untrusted one gets the approval request filed.
//
// false means a 403 has been written.
func (s *Service) clientlessDeviceGateAllows(c *gin.Context, clientID, userID string) bool {
	if s.config == nil || !s.deviceTrustGateBlocks(clientID, false) {
		return true
	}
	ctx := c.Request.Context()
	clientIP, userAgent := c.ClientIP(), c.GetHeader("User-Agent")
	// Without the risk service no device can be judged, so none is trusted.
	if s.riskService != nil {
		fingerprint := s.riskService.ComputeDeviceFingerprint(clientIP, userAgent)
		if s.riskService.IsDeviceTrusted(ctx, userID, fingerprint) {
			return true
		}
		deviceID, _, _ := s.riskService.RegisterDevice(ctx, userID, fingerprint, clientIP, userAgent, "")
		if s.requestDeviceTrust(ctx, userID, deviceID, fingerprint, clientIP, userAgent) {
			return true
		}
	}
	s.logger.Warn("clientless access blocked: device not trusted",
		logsafe.String("user_id", userID), zap.String("client_id", s.config.BrowZerClientID))
	s.logAuditEvent(ctx, "authentication", "oauth", "oauth_access_denied", "denied",
		userID, clientIP, userID, "user",
		map[string]interface{}{"reason": "device_not_trusted", "enforcement_point": "oidc"})
	c.JSON(403, gin.H{"error": "device_not_trusted", "error_description": deviceNotTrustedMessage})
	return false
}
