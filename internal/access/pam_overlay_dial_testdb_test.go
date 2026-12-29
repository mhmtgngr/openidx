package access

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

// overlayDials is a stub overlay: it records each dialed service and each
// direct dial the service made.
type overlayDials struct {
	mu       sync.Mutex
	services []string
	direct   []string
}

func (d *overlayDials) seen() (services, direct []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.services), slices.Clone(d.direct)
}

// overlay connects the service to a stub overlay whose every service ends at
// the test target, and counts the direct dials.
func (f *commandFixture) overlay() *overlayDials {
	f.t.Helper()
	d := &overlayDials{}
	f.svc.zitiProvider = newZitiProviderWith(&ZitiManager{logger: zap.NewNop(),
		dialService: func(name string) (net.Conn, error) {
			d.mu.Lock()
			d.services = append(d.services, name)
			d.mu.Unlock()
			return net.Dial("tcp", f.target.Addr)
		}})
	old := sshDialWithTimeout
	sshDialWithTimeout = func(network, addr string, cfg *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
		d.mu.Lock()
		d.direct = append(d.direct, addr)
		d.mu.Unlock()
		return old(network, addr, cfg, timeout)
	}
	f.t.Cleanup(func() { sshDialWithTimeout = old })
	return d
}

// onOverlay moves an entry onto the overlay. Its hostname becomes a
// documentation address nothing answers at, so only the overlay reaches the
// target.
func (f *commandFixture) onOverlay(entryID string) {
	f.t.Helper()
	f.exec(`UPDATE pam_entries SET reach_mode = 'ziti', hostname = '192.0.2.10', ziti_service_name = $2,
		ziti_intercept_port = $3 WHERE id = $1`, entryID, pamZitiServiceName(entryID), 14000+int(time.Now().UnixNano()%999))
	f.t.Cleanup(func() {
		f.exec(`UPDATE pam_entries SET ziti_intercept_port = NULL WHERE id = $1`, entryID)
	})
}

func TestAnOverlayEntryIsDialedThroughTheOverlay(t *testing.T) {
	f := newCommandFixture(t)
	f.gate()
	f.svc.config.PAMSSHGateZitiAdvertisedAddr = f.svc.config.PAMSSHGateAdvertisedAddr
	d := f.overlay()
	ws, gated := f.sshEntry("ov-ws"), f.sshEntry("ov-gate")
	f.onOverlay(ws)
	f.threeRules(gated)

	f.browserShell(f.operator, ws).run(t, "true", "browser")
	f.onOverlay(gated)
	c, _, _ := f.gatedShell(f.operator, gated)
	c.run(t, "true", "gate")

	services, direct := d.seen()
	want := []string{pamZitiServiceName(ws), pamZitiServiceName(gated)}
	if !slices.Equal(services, want) || len(direct) != 0 {
		t.Fatalf("overlay dials %v, direct dials %v; want %v and none", services, direct, want)
	}
}

func TestADirectEntryIsNotDialedThroughTheOverlay(t *testing.T) {
	f := newCommandFixture(t)
	f.gate()
	d := f.overlay()
	ws, gated := f.sshEntry("direct-ws"), f.sshEntry("direct-gate")
	f.threeRules(gated)

	f.browserShell(f.operator, ws).run(t, "true", "browser")
	c, _, _ := f.gatedShell(f.operator, gated)
	c.run(t, "true", "gate")

	services, direct := d.seen()
	if len(services) != 0 || len(direct) != 2 {
		t.Fatalf("overlay dials %v, direct dials %v; want none and two", services, direct)
	}
}

func TestAnOverlayEntryIsRefusedWhileTheOverlayIsDown(t *testing.T) {
	f := newCommandFixture(t)
	f.gate()
	f.svc.config.PAMSSHGateZitiAdvertisedAddr = f.svc.config.PAMSSHGateAdvertisedAddr
	d := f.overlay()
	ws, gated := f.sshEntry("down-ws"), f.sshEntry("down-gate")
	f.onOverlay(ws)
	f.onOverlay(gated)
	f.threeRules(gated)
	f.exec(`UPDATE pam_entries SET require_approval = true WHERE id = $1`, ws)
	request := f.approval(ws)
	f.exec(`UPDATE pam_entry_access_requests SET requester_id = $2 WHERE id = $1`, request, f.operator)

	refused := func(why string) {
		t.Helper()
		code, body := f.call(f.operator, http.MethodGet, "/pam/entries/"+ws+"/ws?proto=ssh", "")
		if code != http.StatusServiceUnavailable || body["code"] != "overlay_unavailable" {
			t.Errorf("%s, browser terminal: %d %v", why, code, body)
		}
		code, body = f.call(f.operator, http.MethodPost, "/pam/entries/"+gated+"/connect", "{}")
		msg, _ := json.Marshal(body)
		if code != http.StatusServiceUnavailable || !strings.Contains(string(msg), "OpenZiti overlay") ||
			body["connect_url"] != nil {
			t.Errorf("%s, gated launch: %d %v", why, code, body)
		}
	}
	// A manager with no overlay context, then none at all.
	f.svc.zitiProvider = newZitiProviderWith(&ZitiManager{logger: zap.NewNop()})
	refused("no context")
	f.svc.zitiProvider = NewZitiProvider()
	refused("no manager")

	if got := f.scalar(`SELECT status FROM pam_entry_access_requests WHERE id = $1`, request); got != "approved" {
		t.Errorf("a refused launch spent the approval: %s", got)
	}

	// The overlay is up and its dial fails: no session, and no other way in.
	f.svc.zitiProvider = newZitiProviderWith(&ZitiManager{logger: zap.NewNop(),
		dialService: func(string) (net.Conn, error) { return nil, errors.New("no terminator") }})
	code, body := f.call(f.operator, http.MethodGet, "/pam/entries/"+ws+"/ws?proto=ssh", "")
	if code != http.StatusBadGateway {
		t.Errorf("a failed overlay dial: %d %v", code, body)
	}

	// The overlay goes down between the launch and guacd opening the session.
	f.overlay()
	code, body = f.call(f.operator, http.MethodPost, "/pam/entries/"+gated+"/connect", "{}")
	if code != http.StatusOK {
		t.Fatalf("launch with the overlay up: %d %v", code, body)
	}
	f.broker.mu.Lock()
	params := f.broker.conns[body["connection_id"].(string)].Params
	f.broker.mu.Unlock()
	f.svc.zitiProvider = NewZitiProvider()
	client, err := ssh.Dial("tcp", f.svc.config.PAMSSHGateAdvertisedAddr, &ssh.ClientConfig{
		User: params["username"], Auth: []ssh.AuthMethod{ssh.Password(params["password"])},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) //nolint:gosec // test
	if err == nil {
		defer client.Close()
		if s, err := client.NewSession(); err == nil {
			out, _ := s.StdoutPipe()
			if s.Shell() == nil {
				if b, _ := io.ReadAll(out); len(b) != 0 {
					t.Errorf("a session opened with the overlay down: %q", b)
				}
			}
		}
	}
	if _, direct := d.seen(); len(direct) != 0 {
		t.Errorf("direct dials to an overlay entry's host: %v", direct)
	}
}

// The access service may dial exactly the SSH entries on the overlay, and the
// reconcile gives that to entries enabled before it was needed.
func TestTheServiceDialsExactlyThePamSSHServices(t *testing.T) {
	f := newCommandFixture(t)
	sshEntry, rdpEntry, gone := f.sshEntry("dial-ssh"), f.sshEntry("dial-rdp"), f.sshEntry("dial-off")
	f.onOverlay(sshEntry)
	f.onOverlay(rdpEntry)
	f.exec(`UPDATE pam_entries SET entry_type = 'rdp' WHERE id = $1`, rdpEntry)

	const own, broker = "@proxy-id", pamBrokerDialerRole
	policy := func(id, entryID string, roles ...string) ZitiServicePolicyInfo {
		name := pamZitiServiceName(entryID)
		return ZitiServicePolicyInfo{ID: id, Name: "openidx-dial-" + name, Type: "Dial", Semantic: "AnyOf",
			ServiceRoles: []string{"#" + name}, IdentityRoles: roles}
	}
	listing, _ := json.Marshal(map[string]any{
		"data": []ZitiServicePolicyInfo{
			policy("p-ssh", sshEntry, broker),
			policy("p-rdp", rdpEntry, broker),
			policy("p-gone", gone, broker, own),
			{ID: "p-other", Name: "openidx-dial-wiki", Type: "Dial", IdentityRoles: []string{"#access-proxy-clients"}},
			// A route's own policy, which names this identity for the route.
			{ID: "p-route", Name: "openidx-dial-openidx-pam-portal", Type: "Dial", IdentityRoles: []string{own}},
		},
		"meta": map[string]any{"pagination": map[string]int{"totalCount": 5}},
	})
	var mu sync.Mutex
	put := map[string][]string{}
	identities := `{"data":[{"id":"proxy-id","name":"access-proxy"}]}`
	stub := newZitiStub(t).ok("GET /edge/management/v1/service-policies", string(listing))
	stub.on("GET /edge/management/v1/identities", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, identities)
	})
	stub.on("PUT /edge/management/v1/service-policies/", func(w http.ResponseWriter, r *http.Request) {
		var p ZitiServicePolicyInfo
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		defer mu.Unlock()
		put[strings.TrimPrefix(r.URL.Path, "/edge/management/v1/service-policies/")] = p.IdentityRoles
	})
	zm := zitiManagerAgainst(t, stub, f.db)

	zm.reconcilePamDialPolicies(f.octx())
	if len(put) != 2 || !slices.Equal(put["p-ssh"], []string{broker, own}) || !slices.Equal(put["p-gone"], []string{broker}) {
		t.Fatalf("policies written: %v", put)
	}

	// Without knowing its own identity it changes nothing.
	identities, put = `{"data":[]}`, map[string][]string{}
	zm.reconcilePamDialPolicies(f.octx())
	if len(put) != 0 {
		t.Fatalf("policies written with no identity: %v", put)
	}
}
