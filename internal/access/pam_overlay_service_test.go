package access

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"

	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/ziti"
	"github.com/openziti/sdk-golang/ziti/edge"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

// The access service's dial on PAM services is for SSH sessions: a proxied
// route or an MCP server that names one does not get through on it.
func TestAPamServiceIsNotReachedThroughTheProxyTransport(t *testing.T) {
	pam := pamZitiServiceName("8a1f0c52-6f0e-4a53-9d0b-0c6f3f0f7a11")
	var dialed []string
	zm := &ZitiManager{logger: zap.NewNop(), dialService: func(name string) (net.Conn, error) {
		dialed = append(dialed, name)
		return nil, errors.New("no terminator")
	}}
	get := func(name string) error {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+name+"/", nil)
		resp, err := zm.ZitiTransport(name).RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(pam); !errors.Is(err, errPamServiceNotProxied) {
		t.Errorf("a route naming a PAM service: %v", err)
	}
	for _, own := range []string{"openidx-wiki", "openidx-pam-portal"} {
		if err := get(own); err == nil || errors.Is(err, errPamServiceNotProxied) {
			t.Errorf("a route naming its own service %s: %v", own, err)
		}
	}
	s := &Service{logger: zap.NewNop(), zitiProvider: newZitiProviderWith(zm)}
	if _, _, err := s.forwardMCP(context.Background(), &MCPServer{ZitiService: pam}, "t", nil); !errors.Is(err, errPamServiceNotProxied) {
		t.Errorf("an MCP server naming a PAM service: %v", err)
	}
	if !slices.Equal(dialed, []string{"openidx-wiki", "openidx-pam-portal"}) {
		t.Errorf("dialed %v, want the routes' own services only", dialed)
	}
}

// staleContext is an overlay context whose service list is behind the
// controller's until RefreshService is called.
type staleContext struct {
	ziti.Context
	cached, current string
	dials           int
}

func detail(id string) *rest_model.ServiceDetail {
	d := &rest_model.ServiceDetail{}
	d.ID = &id
	return d
}

func (c *staleContext) GetService(string) (*rest_model.ServiceDetail, bool) {
	return detail(c.cached), c.cached != ""
}

func (c *staleContext) RefreshService(string) (*rest_model.ServiceDetail, error) {
	c.cached = c.current
	if c.current == "" {
		return nil, nil
	}
	return detail(c.current), nil
}

var errReached = errors.New("reached the service")

func (c *staleContext) DialWithOptions(string, *ziti.DialOptions) (edge.Conn, error) {
	c.dials++
	if c.cached == "" || c.cached != c.current {
		return nil, errors.New("service not found")
	}
	return nil, errReached
}

func TestAnEntryJustPutOnTheOverlayIsDialedAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		cached, current string
		reached         bool
		dials           int
	}{
		"not listed yet":            {"", "new", true, 2},
		"listed by its old id":      {"old", "new", true, 2},
		"up to date, dialed once":   {"new", "new", true, 1},
		"not granted, not repeated": {"", "", false, 1},
	} {
		zc := &staleContext{cached: tc.cached, current: tc.current}
		s := &Service{logger: zap.NewNop(), zitiProvider: newZitiProviderWith(&ZitiManager{logger: zap.NewNop(), zitiCtx: zc})}
		_, err := s.dialPamTargetSSH(context.Background(), &pamLaunchEntry{Hostname: "192.0.2.10", Port: 22,
			ReachMode: "ziti", ZitiServiceName: pamZitiServiceName("x")}, &ssh.ClientConfig{})
		if err == nil || errors.Is(err, errReached) != tc.reached || zc.dials != tc.dials {
			t.Errorf("%s: %v after %d dials", name, err, zc.dials)
		}
	}
}
