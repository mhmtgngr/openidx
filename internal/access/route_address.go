package access

// A ROUTE'S ADDRESS IS ONE AN APPLICATION CAN BE OPENED AT.
//
// A route at one of OpenIDX's own hosts, or at a name services call each other
// by, is never an application host (applicationRoute): it was saved and then
// silently not served as one. Saving such a from_url is refused. A route
// already stored keeps working, and may be edited while it keeps its host.

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const fromURLRefusedCode = "from_url_refused"

// routeAddressHost is the host from_url names, read by the function that fills
// proxy_routes.host, so it is the host the route would be matched by. It is ""
// for an address that names none, such as a bare path or an ssh:// address.
func (s *Service) routeAddressHost(ctx context.Context, fromURL string) (string, error) {
	var host string
	if err := s.db.Pool.QueryRow(ctx, `SELECT COALESCE(proxy_route_host($1), '')`, fromURL).Scan(&host); err != nil {
		return "", fmt.Errorf("read the host of from_url: %w", err)
	}
	return host, nil
}

// routeAddressRefusal is why from_url cannot be saved, or "" when it can.
func (s *Service) routeAddressRefusal(ctx context.Context, fromURL string) (string, error) {
	host, err := s.routeAddressHost(ctx, fromURL)
	if err != nil || host == "" {
		return "", err
	}
	switch {
	case isOpenIDXHost(s.config, host):
		return fmt.Sprintf("from_url: %s is one of OpenIDX's own hosts, so a route there is never served as "+
			"an application; give the application a host name of its own", host), nil
	case internalName(host):
		return fmt.Sprintf("from_url: %s is an internal name (a single label, an IP address or a cluster name), "+
			"so a route there is never served as an application; use a dotted name such as app.example.com", host), nil
	}
	return "", nil
}

// answerRouteAddressRefused answers 400 for a from_url that cannot be saved
// (500 when it cannot be judged) and reports whether it answered. storedFromURL
// is the route's address before an update, "" for a new route: an update that
// keeps the host is not judged.
func (s *Service) answerRouteAddressRefused(c *gin.Context, storedFromURL, fromURL string) bool {
	ctx := c.Request.Context()
	reason, err := s.routeAddressRefusal(ctx, fromURL)
	if err == nil && reason != "" && storedFromURL != "" {
		var stored, asked string
		if stored, err = s.routeAddressHost(ctx, storedFromURL); err == nil {
			if asked, err = s.routeAddressHost(ctx, fromURL); err == nil && stored == asked {
				return false
			}
		}
	}
	if err != nil {
		s.logger.Error("a route's address could not be checked", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the route's address could not be checked"})
		return true
	}
	if reason == "" {
		return false
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": reason, "code": fromURLRefusedCode})
	return true
}

// refusePublishHost is the publish paths' form of the route API's refusal: a
// publishRefusedError when publicHost can never be an application host. The host
// the application already holds (storedHost) keeps publishing.
func (s *Service) refusePublishHost(ctx context.Context, publicHost, storedHost string) error {
	// Anything but a host and a port would be stored as part of the route's
	// address, and no sign-in return address is registered for it, so nobody
	// could sign in. The host the application already holds is judged too.
	if reason := publicHostSyntaxRefusal(publicHost); reason != "" {
		return &publishRefusedError{status: http.StatusBadRequest, msg: reason, code: fromURLRefusedCode}
	}
	reason, err := s.routeAddressRefusal(ctx, "https://"+publicHost)
	if err != nil || reason == "" {
		return err
	}
	if storedHost != "" {
		held, err := s.resolveAppPublicHost(storedHost, "")
		if err != nil {
			return err
		}
		var stored, asked string
		if stored, err = s.routeAddressHost(ctx, "https://"+held); err != nil {
			return err
		}
		if asked, err = s.routeAddressHost(ctx, "https://"+publicHost); err != nil {
			return err
		}
		if stored == asked {
			return nil
		}
	}
	return &publishRefusedError{status: http.StatusBadRequest, msg: reason, code: fromURLRefusedCode}
}

// answerBulkAddressRefused refuses a bulk list naming any address that cannot
// be saved, as a whole, and reports whether it answered.
func (s *Service) answerBulkAddressRefused(c *gin.Context, list []bulkRoute) bool {
	var refused []string
	for _, r := range list {
		reason, err := s.routeAddressRefusal(c.Request.Context(), r.FromURL)
		if err != nil {
			s.logger.Error("bulk routes: could not check the addresses", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create routes"})
			return true
		}
		if reason != "" {
			refused = append(refused, r.Name+": "+reason)
		}
	}
	if len(refused) == 0 {
		return false
	}
	c.JSON(http.StatusBadRequest, gin.H{
		"error":            "some addresses are refused; nothing was created: " + strings.Join(refused, "; "),
		"code":             fromURLRefusedCode,
		"from_url_refused": refused,
	})
	return true
}
