// Package access — the SSH gate: how command rules reach a Guacamole session.
//
// guacd speaks to the target itself, so for an entry with command rules it is
// pointed at this service instead (sshgate.Server), with a login that works
// once. The gate reads the vault credential, connects to the target and
// relays, holding each command line until the rules have judged it. The vault
// credential never reaches guacd. Where the gate cannot serve a launch the
// launch is refused: there is no unenforced session.
package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/openidx/openidx/internal/access/sshgate"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// sshGateTicketTTL is how long a gate login waits for guacd: the time between
// the launch and the browser opening the session.
const sshGateTicketTTL = 2 * time.Minute

// sshGate is the running gate of this replica.
type sshGate struct {
	server  *sshgate.Server
	tickets sshgate.Tickets
	hostKey ssh.Signer
}

// StartSSHGate listens for the sessions guacd relays through the gate. It does
// nothing when PAM_SSH_GATE_LISTEN_ADDR is empty.
func (s *Service) StartSSHGate() error {
	if s.config == nil || s.config.PAMSSHGateListenAddr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", s.config.PAMSSHGateListenAddr)
	if err != nil {
		return fmt.Errorf("ssh gate: %w", err)
	}
	if err := s.serveSSHGate(ln); err != nil {
		_ = ln.Close()
		return err
	}
	s.logger.Info("SSH gate listening", zap.String("addr", ln.Addr().String()))
	return nil
}

func (s *Service) serveSSHGate(ln net.Listener) error {
	// Replicas share the host key through the session secret. The built-in
	// placeholder is public, so it gives a key of this process's own.
	var secret []byte
	if v := s.config.AccessSessionSecret; v != "" && !strings.Contains(v, "change-me") {
		secret = []byte(v)
	} else {
		s.logger.Warn("ssh gate: ACCESS_SESSION_SECRET is not set, so the host key is new on every start and differs between replicas")
	}
	key, err := sshgate.HostKey(secret)
	if err != nil {
		return fmt.Errorf("ssh gate host key: %w", err)
	}
	var tickets sshgate.Tickets = sshgate.NewMemoryTickets()
	if s.redis != nil && s.redis.Client != nil {
		tickets = sshgate.RedisTickets{Client: s.redis.Client}
	}
	gate := &sshGate{tickets: tickets, hostKey: key}
	gate.server = sshgate.NewServer(&sshGateBackend{s: s, tickets: tickets}, key, s.logger)
	s.sshGate = gate
	go func() {
		if err := gate.server.Serve(ln); err != nil {
			s.logger.Error("ssh gate stopped", zap.Error(err))
		}
	}()
	return nil
}

// StopSSHGate closes the listener and the sessions through it.
func (s *Service) StopSSHGate() {
	if s.sshGate != nil {
		_ = s.sshGate.server.Close()
	}
}

// sshGatePlan is a launch that goes through the gate.
type sshGatePlan struct {
	s      *Service
	gate   *sshGate
	host   string
	port   int
	ticket sshgate.Ticket
}

// gateRefused is a launch of an entry with command rules that the gate cannot
// serve.
func gateRefused(why string) *pamLaunchFailure {
	return &pamLaunchFailure{http.StatusServiceUnavailable, "command_rules_unenforceable",
		"this entry has SSH command rules that cannot be enforced on this session: " + why}
}

// planSSHGate answers nil, nil for a launch no command rule applies to.
func (s *Service) planSSHGate(c *gin.Context, orgID, userID string, entry *pamLaunchEntry, protocol string, broker *GuacamoleClient) (*sshGatePlan, *pamLaunchFailure) {
	if protocol != "ssh" {
		return nil, nil
	}
	rules, err := s.sshCommandRules(c.Request.Context(), orgID, entry.ID, userID, pamCallerRoles(c))
	if err != nil {
		s.logger.Error("launch: command rules could not be read",
			zap.String("entry_id", logsafe.Clean(entry.ID)), zap.Error(err))
		return nil, &pamLaunchFailure{http.StatusInternalServerError, "command_rules_unreadable",
			"the command rules could not be read"}
	}
	if len(rules) == 0 {
		return nil, nil
	}
	if _, err := sshgate.NewPolicy(rules); err != nil {
		return nil, gateRefused(err.Error())
	}
	if s.sshGate == nil {
		return nil, gateRefused("the SSH gate is not running (PAM_SSH_GATE_LISTEN_ADDR)")
	}
	addr := s.config.PAMSSHGateAdvertisedAddr
	if entry.ReachMode == "ziti" {
		addr = s.config.PAMSSHGateZitiAdvertisedAddr
	}
	host, portText, err := net.SplitHostPort(addr)
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || host == "" {
		return nil, gateRefused("this entry's session broker has no address for the SSH gate")
	}
	// The gate dials an overlay target itself, so without the overlay the
	// session has nowhere to go.
	if entry.ReachMode == "ziti" {
		if _, err := s.pamOverlay(); err != nil {
			return nil, gateRefused(err.Error())
		}
	}
	if !broker.perUserIdentities {
		return nil, gateRefused("per-user broker identities are off (GUACAMOLE_PER_USER_IDENTITIES)")
	}
	if s.config.PAMSSHRequireHostKey {
		if pin, err := pamSSHPin(entry.Settings); err != nil || pin == "" {
			return nil, gateRefused("this entry has no pinned SSH host key")
		}
	}
	entry.SessionID = uuid.NewString()
	return &sshGatePlan{s: s, gate: s.sshGate, host: host, port: port, ticket: sshgate.Ticket{
		OrgID: orgID, EntryID: entry.ID, SessionID: entry.SessionID, UserID: userID,
		Roles: append([]string(nil), pamCallerRoles(c)...), Uses: 1,
	}}, nil
}

// apply points the broker's connection at the gate: a one-time login, and the
// gate's host key so guacd refuses anything else at that address.
func (p *sshGatePlan) apply(ctx context.Context, params map[string]string, entry *pamLaunchEntry) (string, int, error) {
	// File transfer is a second login by guacd.
	if params["enable-sftp"] == "true" {
		p.ticket.Uses = 2
	}
	user, password, err := p.gate.tickets.Issue(ctx, p.ticket, sshGateTicketTTL)
	if err != nil {
		return "", 0, err
	}
	delete(params, "private-key")
	delete(params, "passphrase")
	params["username"] = user
	params["password"] = password
	params["host-key"] = knownHostsLine(p.host, p.port, p.gate.hostKey.PublicKey())
	return p.host, p.port, nil
}

// closeDirectSSHConnections takes away what this user was given before the
// entry's rules applied: READ on a broker connection that reaches the target
// without the gate. The connection itself is left for the users of the same
// entry whom no rule applies to.
func (s *Service) closeDirectSSHConnections(ctx context.Context, broker *GuacamoleClient, entry *pamLaunchEntry, guacUser string) error {
	conns, err := broker.ListConnections(ctx)
	if err != nil {
		return err
	}
	gated := "pam-" + entry.ID + "-g-"
	for _, conn := range conns {
		own := conn.Name == "pam-"+entry.ID || strings.HasPrefix(conn.Name, "pam-"+entry.ID+"-x-")
		if strings.HasPrefix(conn.Name, gated) || (!own && conn.ID != entry.GuacConnectionID) {
			continue
		}
		if err := broker.revokeConnectionRead(ctx, guacUser, conn.ID); err != nil {
			return err
		}
	}
	return nil
}

// pamSSHPin is the host key an entry pins for its target, as an
// authorized_keys line: ssh_host_key, or the known_hosts line in host-key that
// guacd takes on a session without the gate. Empty when it pins none.
func pamSSHPin(settings map[string]interface{}) (string, error) {
	for _, key := range []string{"ssh_host_key", "host-key"} {
		if _, text := settings[key].(string); !text && settings[key] != nil {
			return "", fmt.Errorf("entry's %s setting is not text", key)
		}
	}
	if pin := pamEntrySSHHostKey(settings); pin != "" {
		return pin, nil
	}
	line, _ := settings["host-key"].(string)
	if strings.TrimSpace(line) == "" {
		return "", nil
	}
	marker, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		return "", fmt.Errorf("entry pins an unparsable ssh host key: %w", err)
	}
	// @revoked names a key to refuse and @cert-authority a signer; neither is
	// the key the target presents.
	if marker != "" {
		return "", fmt.Errorf("entry's host-key line is marked @%s, which pins no host key", marker)
	}
	return string(ssh.MarshalAuthorizedKey(key)), nil
}

// pinPamGuacHostKey gives a session guacd opens itself the entry's
// ssh_host_key pin: host-key, under the address guacd dials, is all guacd
// checks. An entry with only a known_hosts line keeps it as written.
func pinPamGuacHostKey(params map[string]string, settings map[string]interface{}, host string, port int) error {
	if settings["ssh_host_key"] == nil {
		return nil
	}
	pin, err := pamSSHPin(settings)
	if err != nil || pamEntrySSHHostKey(settings) == "" {
		return err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pin))
	if err != nil {
		return fmt.Errorf("entry pins an unparsable ssh host key: %w", err)
	}
	params["host-key"] = knownHostsLine(host, port, key)
	return nil
}

func knownHostsLine(host string, port int, key ssh.PublicKey) string {
	return knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))}, key)
}

// sshGateBackend is the service behind the gate's listener.
type sshGateBackend struct {
	s       *Service
	tickets sshgate.Tickets
}

// Redeem implements sshgate.Backend.
func (b *sshGateBackend) Redeem(ctx context.Context, user, password string) (sshgate.Ticket, error) {
	return b.tickets.Redeem(ctx, user, password)
}

var errGateSessionOver = errors.New("the session is no longer allowed")

// Open implements sshgate.Backend: the session is checked again, and the
// target is dialled with the vault credential under the entry's host-key and
// reach-mode rules.
func (b *sshGateBackend) Open(ctx context.Context, t sshgate.Ticket) (*sshgate.Upstream, error) {
	s := b.s
	org := orgctx.Org{ID: t.OrgID}
	octx := orgctx.With(ctx, org)

	var status string
	var enabled bool
	if err := s.db.Pool.QueryRow(octx, `
		SELECT s.status, u.enabled, o.slug
		  FROM pam_entry_sessions s
		  JOIN users u ON u.id = s.user_id AND u.org_id = s.org_id
		  JOIN organizations o ON o.id = s.org_id
		 WHERE s.id = $1 AND s.org_id = $2 AND s.entry_id = $3 AND s.user_id = $4`,
		t.SessionID, t.OrgID, t.EntryID, t.UserID).Scan(&status, &enabled, &org.Slug); err != nil {
		return nil, fmt.Errorf("read the session: %w", err)
	}
	if status != "active" || !enabled {
		return nil, errGateSessionOver
	}
	entry, typeInfo, err := s.pamLaunchEntryByID(octx, t.EntryID, t.OrgID)
	if err != nil {
		return nil, fmt.Errorf("read the entry: %w", err)
	}
	if typeInfo.Protocol != "ssh" {
		return nil, errGateSessionOver
	}
	client, err := s.dialPamSSH(octx, t.OrgID, &entry)
	if err != nil {
		return nil, err
	}
	done, stop := make(chan struct{}), make(chan struct{})
	go s.watchPamTerminal(t.OrgID, t.SessionID, stop, func() { close(done) })
	return &sshgate.Upstream{
		Client:    client,
		Control:   s.newSSHControl(org, &entry, t.UserID, t.Roles, t.SessionID, ""),
		AllowSFTP: entry.Policy.AllowFileTransfer && t.Uses > 1,
		Done:      done,
		Close: func() {
			close(stop)
			_ = client.Close()
		},
	}, nil
}

// dialPamSSH logs in to an entry's target with its vault credential.
func (s *Service) dialPamSSH(ctx context.Context, orgID string, entry *pamLaunchEntry) (*ssh.Client, error) {
	target, err := s.resolvePamLaunchTarget(ctx, orgID, entry)
	if err != nil {
		return nil, fmt.Errorf("resolve the credential: %w", err)
	}
	var cred []byte
	var secretType string
	if target.SecretID != "" && s.vaultSvc != nil {
		bctx := orgctx.WithBypassRLS(ctx)
		if cred, err = s.vaultSvc.Use(bctx, orgID, target.SecretID); err != nil {
			return nil, fmt.Errorf("read the credential: %w", err)
		}
		if err := s.db.Pool.QueryRow(bctx,
			`SELECT type FROM vault_secrets WHERE id=$1 AND org_id=$2`, target.SecretID, orgID).Scan(&secretType); err != nil {
			return nil, fmt.Errorf("read the credential's type: %w", err)
		}
	}
	username := target.Username
	if username == "" {
		username = "root"
	}
	pin, err := pamSSHPin(entry.Settings)
	if err != nil {
		return nil, err
	}
	if pin == "" {
		if s.config.PAMSSHRequireHostKey {
			return nil, errors.New("this entry has no pinned SSH host key")
		}
		s.logger.Warn("ssh gate: ssh host key not pinned for this entry", logsafe.String("entry_id", entry.ID))
	}
	cfg, err := buildSSHClientConfig(username, secretType, cred, pin)
	for i := range cred {
		cred[i] = 0
	}
	if err != nil {
		return nil, err
	}
	return s.dialPamTargetSSH(ctx, entry, cfg)
}
