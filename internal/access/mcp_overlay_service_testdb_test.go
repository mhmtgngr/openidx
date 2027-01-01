package access

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/middleware"
)

// An MCP server is dialed with the access service's own overlay identity, so
// it may name only a service its organization holds: at create, and again
// before every dial.
func TestAnMCPServerNamesOnlyItsOrganizationsOverlayService(t *testing.T) {
	f := newZitiScopeFixture(t)
	routed := "routed-" + f.sfx
	f.exec(`INSERT INTO proxy_routes (id, name, from_url, to_url, ziti_service_name, org_id)
		VALUES (gen_random_uuid(), $1::text, 'http://'||$1::text||'.example.com', 'http://10.0.0.5', $1::text, $2::uuid)`,
		routed, middleware.DefaultOrgID)

	var mu sync.Mutex
	var dialed []string
	f.svc.ziti().dialService = func(name string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, name)
		mu.Unlock()
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 4096)
			if _, err := server.Read(buf); err == nil {
				_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}
		}()
		return client, nil
	}

	create := func(name, svc string) error {
		_, err := f.svc.CreateMCPServer(f.ctx, middleware.DefaultOrgID,
			&MCPServerInput{Name: name + f.sfx, ZitiService: svc, Enabled: true})
		return err
	}
	for label, svc := range map[string]string{
		"another organization's": f.svcB,
		"the install's router":   BrowZerRouterServiceName,
		"one nobody holds":       "unheld-" + f.sfx,
		"a PAM entry's":          pamZitiServicePrefix + uuid.NewString(),
	} {
		if err := create("refused-"+svc, svc); err == nil {
			t.Errorf("%s service was accepted", label)
		}
	}
	for _, svc := range []string{f.svcA, routed} {
		if err := create("own-"+svc, svc); err != nil {
			t.Fatalf("own service %s refused: %v", svc, err)
		}
		status, _, err := f.svc.forwardMCP(context.Background(),
			&MCPServer{OrgID: middleware.DefaultOrgID, ZitiService: svc}, "echo", []byte(`{}`))
		if err != nil || status != http.StatusOK {
			t.Fatalf("own service %s: status %d, %v", svc, status, err)
		}
	}

	// A row already stored, or a name claimed since it was saved.
	_, _, err := f.svc.forwardMCP(context.Background(),
		&MCPServer{OrgID: middleware.DefaultOrgID, ZitiService: f.svcB}, "echo", []byte(`{}`))
	if err == nil {
		t.Error("another organization's service was dialed")
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(dialed, " "); strings.Contains(got, f.svcB) {
		t.Errorf("dialed %q", got)
	}
}
