// Package access — clientless in-browser SSH over a WebSocket->TCP relay.
//
// This is the "wasm-ssh" renderer's server side (dark-platform / clientless
// remote access). A PAM entry whose renderer is 'wasm-ssh' is opened by an
// xterm.js terminal in the browser; that terminal connects to
//
//	GET /api/v1/access/pam/entries/:id/ws?proto=ssh
//
// and this handler:
//  1. Runs the SAME permission + approval gate as handlePamConnect
//     (pamEntryAllowed + checkAndConsumePamApproval) BEFORE upgrading the
//     socket — an unauthorized caller never reaches the target.
//  2. Resolves the entry's credential (vault) server-side and opens an SSH
//     session to the entry's target (dialPamTargetSSH: its OpenZiti service in
//     ziti reach mode, its real host in direct mode). The plaintext credential never leaves the process.
//  3. Bridges the WebSocket <-> the SSH channel: browser stdin -> SSH, SSH
//     stdout/stderr -> browser, and forwards terminal resize messages.
//  4. Records the session in pam_entry_sessions and audits start/end.
//
// No guacd in the path; no client installed on the user's machine. The browser
// tab is the SSH client.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"github.com/openidx/openidx/internal/access/sshgate"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/wsticket"
)

// wsRelayUpgrader upgrades the browser terminal connection. The handler gives it
// the configured origins.
var wsRelayUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
}

// redeemWebSocketTicket authenticates a WebSocket handshake that carries a
// ticket (internal/wsticket): it spends the ticket and puts the token it was
// issued to in the Authorization header, so the bearer middleware that follows
// validates it as on any other request. A handshake with an Authorization
// header of its own, and any request that is not a handshake, passes untouched.
func (s *Service) redeemWebSocketTicket(c *gin.Context) {
	if c.GetHeader("Authorization") != "" || !strings.EqualFold(c.GetHeader("Upgrade"), "websocket") {
		c.Next()
		return
	}
	subprotocol, ticket := wsticket.Offered(c.GetHeader("Sec-WebSocket-Protocol"))
	if ticket == "" {
		c.Next()
		return
	}
	token, err := wsticket.Redeem(c.Request.Context(), s.ticketRedis(), ticket, c.Request.URL.Path)
	if err != nil {
		wsticket.Refuse(c, err)
		return
	}
	if token != "" {
		c.Request.Header.Set("Authorization", "Bearer "+token)
	}
	c.Set(wsSubprotocolKey, subprotocol)
	c.Next()
}

// wsSubprotocolKey holds the subprotocol a ticketed handshake offered.
const wsSubprotocolKey = "ws_subprotocol"

// wsUpgradeHeader selects the subprotocol the browser offered: a browser closes
// a socket whose handshake answer names none of those it offered.
func wsUpgradeHeader(c *gin.Context) http.Header {
	h := http.Header{}
	if sub := c.GetString(wsSubprotocolKey); sub != "" {
		h.Set("Sec-WebSocket-Protocol", sub)
	}
	return h
}

func (s *Service) ticketRedis() *redis.Client {
	if s.redis == nil {
		return nil
	}
	return s.redis.Client
}

// wsClientMessage is a control/data frame sent by the browser terminal.
// type "data" carries keystrokes; type "resize" carries new dimensions.
type wsClientMessage struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

// handlePamWSConnect is GET /pam/entries/:id/ws — the clientless SSH relay.
// Only proto=ssh is supported today (novnc/rdp relays are a later slice).
func (s *Service) handlePamWSConnect(c *gin.Context) {
	entryID := c.Param("id")
	proto := c.Query("proto")
	if proto == "" {
		proto = "ssh"
	}
	if proto != "ssh" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported proto (only 'ssh' is implemented)"})
		return
	}

	// The same fresh second factor as connect. Asked here, not by route
	// middleware: this is a GET, which the route gate lets through as a read,
	// and it opens a shell.
	if !s.freshFactor(c, s.stepUpMode(), "pam.connect") {
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	caller, ok := s.resolvePamCaller(c, org.ID)
	if !ok {
		return // resolvePamCaller already wrote the error
	}
	userID, isAdmin := caller.UserID, caller.Admin

	entry, typeInfo, ok := s.loadPamLaunchEntry(c, org.ID, entryID)
	if !ok {
		return // loadPamLaunchEntry already wrote the error
	}
	if typeInfo.Protocol != "ssh" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "entry is not an SSH session"})
		return
	}

	pinOrgPamPolicy(&entry, caller, s.pamPolicyFor(ctx, org.ID))

	// Permission gate — identical to handlePamConnect. MUST run before upgrade.
	if isAdmin {
		entry.AdminBypass = s.pamAdminBypass(ctx, org.ID, &entry, userID, pamCallerRoles(c))
	} else {
		allowed, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, userID, pamCallerRoles(c), "connect")
		if aclErr != nil {
			s.logger.Error("ws-connect: ACL check failed", zap.Error(aclErr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check permissions"})
			return
		}
		if !allowed {
			c.JSON(http.StatusForbidden, gin.H{"error": "not permitted"})
			return
		}
	}
	if s.refuseIneffectiveExternal(c, org.ID, userID) {
		return
	}
	// The browser terminal records nothing, and an external user's session is
	// recorded (I5): they connect through the broker, which records.
	if caller.External {
		s.refuseExternalPam(c, "pam.launch_denied", entryID, "pam_entry", http.StatusForbidden,
			externalid.ErrRecordingUnavailable, map[string]interface{}{"entry_id": entryID, "path": "browser_terminal"})
		return
	}
	if s.refuseNoLiveDevice(c, org.ID, caller, entryID) {
		return
	}
	// Nor is there a session here a moderator could watch.
	if refuseModeratedEntry(c, &entry, "the browser terminal") {
		return
	}
	// Nor anything that records it, for the entry's own setting or for the
	// organization's.
	if refuseRecordedEntry(c, entry.RecordSession, "the browser terminal") {
		return
	}
	// The overlay gate, which this path did not ask before: under
	// PAM_REQUIRE_ZTNA=enforce a direct-reach SSH entry opened here while its
	// connect was refused.
	if v := s.checkPamZTNA(c, org.ID, userID, entryID, entry.ReachMode, typeInfo.Protocol, false); v.Refuse {
		c.JSON(http.StatusForbidden, gin.H{"error": v.Reason, "code": v.Code})
		return
	}
	// An overlay entry is refused while the overlay is down, before an
	// approval is spent on it.
	if entry.ReachMode == "ziti" {
		if _, err := s.pamOverlay(); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error(), "code": "overlay_unavailable"})
			return
		}
	}
	if s.refuseEntryTarget(c, &entry, userID) {
		return
	}
	// Approval gate — single-use, atomically consumed (admins bypass their own).
	spent := "" // the approval to give back if no session comes of it
	defer func() { s.releasePamApproval(ctx, org.ID, spent) }()
	if entry.RequireApproval && !isAdmin {
		consumed, gateErr := s.checkAndConsumePamApproval(ctx, entryID, userID)
		if spent = consumed; gateErr != nil || spent == "" {
			c.JSON(http.StatusForbidden, gin.H{"error": "session requires approval", "approval_required": true})
			return
		}
	}

	// Resolve credential (server-side; plaintext never leaves this process).
	target, terr := s.resolvePamLaunchTarget(ctx, org.ID, &entry)
	if terr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "credential unavailable"})
		return
	}
	var cred []byte
	var secretType string
	if target.SecretID != "" && s.vaultSvc != nil {
		bctx := orgctx.WithBypassRLS(ctx)
		cred, err = s.vaultSvc.Use(bctx, org.ID, target.SecretID)
		if err != nil {
			s.logger.Warn("ws-connect: vault credential unavailable", zap.String("secret_id", target.SecretID), zap.Error(err))
			c.JSON(http.StatusForbidden, gin.H{"error": "credential unavailable"})
			return
		}
		//orgscope:ignore vault_secrets SELECT under bypass-RLS to determine injection field
		_ = s.db.Pool.QueryRow(bctx, `SELECT type FROM vault_secrets WHERE id=$1`, target.SecretID).Scan(&secretType)
	}

	username := target.Username
	if username == "" {
		username = "root"
	}

	// Build the SSH client config from the injected credential before the
	// upgrade, so a credential failure is a clean HTTP error (not a socket).
	pinnedHostKey, pinErr := pamSSHPin(entry.Settings)
	if pinErr != nil {
		s.logger.Warn("ws-connect: refused, the entry's pinned ssh host key cannot be read",
			logsafe.String("entry_id", entryID), zap.Error(pinErr))
		c.JSON(http.StatusForbidden, gin.H{"error": "this entry's pinned SSH host key cannot be read"})
		return
	}
	if pinnedHostKey == "" {
		if s.config != nil && s.config.PAMSSHRequireHostKey {
			s.logger.Warn("ws-connect: refused, entry pins no ssh host key and PAM_SSH_REQUIRE_HOST_KEY is on",
				logsafe.String("entry_id", entryID))
			c.JSON(http.StatusForbidden, gin.H{"error": "this entry has no pinned SSH host key"})
			return
		}
		// Not an error, but not silent either: an operator asking "which of my
		// entries accept any host key" has to be able to answer it.
		s.logger.Warn("ws-connect: ssh host key not pinned for this entry",
			logsafe.String("entry_id", entryID), zap.String("host", entry.Hostname))
	}
	sshConfig, cfgErr := buildSSHClientConfig(username, secretType, cred, pinnedHostKey)
	// Zero the plaintext as soon as the signer/password is built.
	for i := range cred {
		cred[i] = 0
	}
	if cfgErr != nil {
		s.logger.Warn("ws-connect: ssh config build failed", zap.Error(cfgErr))
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid credential for ssh"})
		return
	}

	// Command rules, read before the upgrade: a session whose rules cannot be
	// read is not opened.
	rules, rerr := s.sshCommandRules(ctx, org.ID, entryID, userID, pamCallerRoles(c))
	if rerr != nil {
		s.logger.Error("ws-connect: command rules could not be read", zap.Error(rerr))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the command rules could not be read"})
		return
	}

	// Dial the target: over the overlay for a ziti entry, directly otherwise.
	sshClient, dialErr := s.dialPamTargetSSH(ctx, &entry, sshConfig)
	if dialErr != nil {
		s.logger.Warn("ws-connect: ssh dial failed", logsafe.String("entry_id", entryID), zap.Error(dialErr))
		c.JSON(http.StatusBadGateway, gin.H{"error": "could not reach target"})
		return
	}
	defer sshClient.Close()

	// Everything below is committed: upgrade the socket and bridge.
	upgrader := wsRelayUpgrader
	upgrader.CheckOrigin = webSocketOrigin(s.config.ConsoleOrigins())
	wsConn, upErr := upgrader.Upgrade(c.Writer, c.Request, wsUpgradeHeader(c))
	if upErr != nil {
		return // Upgrade writes its own error
	}
	defer wsConn.Close()
	wsConn.SetReadLimit(maxWebSocketMessage)

	injected := secretType != "" || username != ""
	sessionID := s.recordPamLaunch(c, org.ID, &entry, "ssh", "", injected, "", "")
	spent = ""
	s.logAuditEvent(c, "pam.ws_connect", entryID, "pam_entry", map[string]interface{}{
		"entry_id": entryID, "renderer": "wasm-ssh", "protocol": "ssh",
		"user_id": userID, "session_id": sessionID, "outcome": "started",
		"host_key_pinned": pinnedHostKey != "",
	})
	defer s.logAuditEvent(c, "pam.ws_disconnect", entryID, "pam_entry", map[string]interface{}{
		"entry_id": entryID, "user_id": userID, "session_id": sessionID, "outcome": "ended",
	})

	// The terminal lives as long as its ledger row does. The kill switch, the
	// lifecycle sweep and the end of the grant that opened it mark the row
	// ended, on whichever replica they run; the watcher here, on the replica
	// holding the connection, closes the terminal within a tick of that. When
	// the terminal closes for any other reason, its row is ended here.
	stop := make(chan struct{})
	if sessionID != "" {
		go s.watchPamTerminal(org.ID, sessionID, stop, func() {
			_ = wsConn.Close()
			_ = sshClient.Close()
		})
	}
	var control sshgate.Control
	if len(rules) > 0 {
		control = s.newSSHControl(org, &entry, userID, pamCallerRoles(c), sessionID, c.ClientIP())
	}
	bridgeSSHOverWebSocket(wsConn, sshClient, control, s.logger)
	close(stop)
	if sessionID != "" {
		s.endPamTerminalRow(org.ID, sessionID)
	}
}

// pamTerminalWatchInterval is how often a browser terminal reads its ledger
// row. A variable so a test can shorten it.
var pamTerminalWatchInterval = 10 * time.Second

// watchPamTerminal closes a browser terminal once its pam_entry_sessions row is
// no longer active (or gone), and returns when stop closes. A read that fails
// is retried on the next tick rather than taken as an end: the database being
// briefly unreachable is not a reason to cut a session nobody ended.
func (s *Service) watchPamTerminal(orgID, sessionID string, stop <-chan struct{}, closeTerminal func()) {
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: orgID})
	ticker := time.NewTicker(pamTerminalWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			var status string
			err := s.db.Pool.QueryRow(ctx,
				`SELECT status FROM pam_entry_sessions WHERE id = $1 AND org_id = $2`, sessionID, orgID).Scan(&status)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				s.logger.Warn("browser terminal: could not read its session row; checking again next tick",
					zap.String("session_id", sessionID), zap.Error(err))
				continue
			}
			if err != nil || status != "active" {
				s.logger.Info("browser terminal: its session was ended; closing it",
					zap.String("session_id", sessionID))
				closeTerminal()
				return
			}
		}
	}
}

// endPamTerminalRow marks a closed browser terminal's ledger row ended. Before
// this the row stayed active after the terminal closed, so the ledger listed
// terminals nobody had open.
func (s *Service) endPamTerminalRow(orgID, sessionID string) {
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: orgID})
	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW()
		  WHERE id = $1 AND org_id = $2 AND status = 'active'`, sessionID, orgID)
	if err != nil {
		s.logger.Warn("browser terminal: could not mark its session ended", zap.String("session_id", sessionID), zap.Error(err))
		return
	}
	// A row something else ended first (the sweep, the kill switch, the
	// sponsor) was published by what ended it.
	if tag.RowsAffected() == 1 {
		s.pamSessionEnded(orgID, sessionID, sessionEndTerminalClosed, "")
	}
}

// pamEntrySSHHostKey reads the entry's pinned SSH host key from its settings
// bag. The value is one authorized_keys line, exactly the shape the SSH
// rotator's connector_config already uses (`host_key`), so an operator writes
// the same thing in both places.
//
// The settings column is free-form JSONB, so this needs no migration: an entry
// gains a pinned key the moment someone puts one there.
func pamEntrySSHHostKey(settings map[string]interface{}) string {
	if settings == nil {
		return ""
	}
	v, _ := settings["ssh_host_key"].(string)
	return strings.TrimSpace(v)
}

// buildSSHClientConfig builds an ssh.ClientConfig from an injected credential.
// A 'ssh_key' secret is used as a private key; anything else is a password.
//
// hostKey is the entry's pinned host key (authorized_keys format), empty when
// the entry has none.
//
//   - A key that is present is ENFORCED, via ssh.FixedHostKey. A stored key
//     that failed to parse is an error, never a silent fall-back to accepting
//     anything: a pin that is displayed and not enforced is the defect this
//     whole programme is about, and it would be worse than no pin at all
//     because someone would believe in it.
//   - No key means the previous behaviour — the connection reaches the target
//     over the Ziti overlay (identity-scoped) or a trusted direct target — and
//     the caller records that the hop was unpinned, in the log and in the audit
//     event, so "which of my entries are unpinned" is answerable.
//
// PAM_SSH_REQUIRE_HOST_KEY turns the second case into a refusal for operators
// who want pinning to be mandatory.
func buildSSHClientConfig(username, secretType string, cred []byte, hostKey string) (*ssh.ClientConfig, error) {
	cb := ssh.InsecureIgnoreHostKey() //nolint:gosec // only when the entry pins no key; see the doc comment
	var algorithms []string
	if hostKey != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
		if err != nil {
			return nil, fmt.Errorf("entry pins an unparsable ssh host key: %w", err)
		}
		cb = ssh.FixedHostKey(pub)
		// A server holds a key of each type and shows the one asked for, so
		// ask for the pinned one.
		algorithms = []string{pub.Type()}
		if pub.Type() == ssh.KeyAlgoRSA {
			algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
		}
	}
	cfg := &ssh.ClientConfig{
		User:              username,
		HostKeyCallback:   cb,
		HostKeyAlgorithms: algorithms,
		Timeout:           15 * time.Second,
	}
	if len(cred) == 0 {
		return nil, fmt.Errorf("no credential to authenticate")
	}
	if secretType == "ssh_key" {
		signer, err := ssh.ParsePrivateKey(cred)
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else {
		pw := string(cred)
		cfg.Auth = []ssh.AuthMethod{ssh.Password(pw)}
	}
	return cfg, nil
}

// sshDialWithTimeout is a small wrapper so tests can stub the dial.
var sshDialWithTimeout = func(network, addr string, cfg *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
	// The guard's dialer judges the address the name has at this moment.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := publishOutbound().DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return sshClientOver(conn, addr, cfg)
}

// bridgeSSHOverWebSocket opens an interactive SSH shell with a PTY and pumps
// bytes both ways until either side closes. Browser frames are JSON control
// messages (data/resize); SSH output is sent as binary WS frames. With control
// set, command rules apply: what is typed goes through the guard (sshgate),
// which holds each Enter until the line has been judged.
func bridgeSSHOverWebSocket(wsConn *websocket.Conn, sshClient *ssh.Client, control sshgate.Control, logger *zap.Logger) {
	session, err := sshClient.NewSession()
	if err != nil {
		_ = wsConn.WriteMessage(websocket.TextMessage, []byte("\r\n[openidx] could not open ssh session\r\n"))
		return
	}
	defer session.Close()

	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := session.RequestPty("xterm-256color", 24, 80, modes); err != nil {
		_ = wsConn.WriteMessage(websocket.TextMessage, []byte("\r\n[openidx] pty request failed\r\n"))
		return
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return
	}
	if err := session.Shell(); err != nil {
		_ = wsConn.WriteMessage(websocket.TextMessage, []byte("\r\n[openidx] shell start failed\r\n"))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Both output pumps and the guard's notices write to the socket, which
	// takes one writer at a time.
	var writeMu sync.Mutex
	toBrowser := func(p []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return wsConn.WriteMessage(websocket.BinaryMessage, p)
	}
	var guard *sshgate.Guard
	var input chan []byte
	if control != nil {
		guard = sshgate.NewGuard(control, stdin, func(msg string) { _ = toBrowser([]byte(msg)) })
		input = make(chan []byte, 64)
		go func() {
			if err := guard.Run(ctx, input); err != nil && ctx.Err() == nil {
				logger.Info("browser terminal: input relay ended", zap.Error(err))
				_ = wsConn.Close()
			}
		}()
	}
	// typed passes keys to the shell, through the guard when rules apply.
	typed := func(p []byte) {
		if guard == nil {
			_, _ = stdin.Write(p)
			return
		}
		select {
		case input <- p:
		case <-ctx.Done():
		}
	}

	var doneOnce sync.Once
	done := make(chan struct{})
	finish := func() { doneOnce.Do(func() { close(done) }) }
	// SSH stdout/stderr -> browser (binary frames).
	pump := func(r interface{ Read([]byte) (int, error) }) {
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				p := buf[:n]
				if guard != nil {
					p = guard.Output(p)
				}
				if werr := toBrowser(p); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		finish()
	}
	go pump(stdout)
	go pump(stderr)

	// Browser -> SSH stdin (+ resize).
	go func() {
		for {
			mt, data, rerr := wsConn.ReadMessage()
			if rerr != nil {
				break
			}
			if mt == websocket.BinaryMessage {
				typed(data)
				continue
			}
			var msg wsClientMessage
			if json.Unmarshal(data, &msg) == nil {
				switch msg.Type {
				case "data":
					typed([]byte(msg.Data))
				case "resize":
					if msg.Cols > 0 && msg.Rows > 0 {
						if guard != nil {
							guard.Resize(msg.Cols, msg.Rows)
						}
						_ = session.WindowChange(msg.Rows, msg.Cols)
					}
				}
			} else {
				typed(data)
			}
		}
		if input != nil {
			close(input)
		}
		finish()
	}()

	<-done
	_ = session.Signal(ssh.SIGTERM)
}

// loadPamLaunchEntry loads the pam_entries columns the launch/relay paths need,
// resolving the entry type. It writes the appropriate HTTP error and returns
// ok=false on not-found / non-session entries. Mirrors the inline load in
// handlePamConnect so both paths agree on scoping and shape.
func (s *Service) loadPamLaunchEntry(c *gin.Context, orgID, entryID string) (pamLaunchEntry, PamEntryType, bool) {
	entry, typeInfo, err := s.pamLaunchEntryByID(c.Request.Context(), entryID, orgID)
	if err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
		case errors.Is(err, errPamEntryNotLaunchable):
			c.JSON(http.StatusBadRequest, gin.H{"error": "entry is not a launchable session"})
		default:
			s.logger.Error("loadPamLaunchEntry: lookup failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
		}
		return entry, PamEntryType{}, false
	}
	return entry, typeInfo, true
}

// errPamEntryNotLaunchable is returned for an entry that exists but is not a
// session (a credential, a note, a website). Named so callers that do not speak
// JSON — the anonymous vendor redemption renders HTML — can tell it apart from
// a missing row without re-deriving the type check.
var errPamEntryNotLaunchable = errors.New("entry is not a launchable session")

// pamLaunchEntryByID is the entry read every launch path shares, with no HTTP
// in it.
//
// The gin-flavoured loadPamLaunchEntry above and handlePamConnect used to hold
// two copies of this SELECT — the older one's doc comment says so outright,
// "mirrors the inline load in handlePamConnect so both paths agree" — and a
// third caller then arrived that speaks HTML rather than JSON and has no
// organization on its context. Two copies of a query that decides reach mode,
// recording and the credential source is how the paths drift; the vendor link
// was already the proof, having reached its target with none of them consulted.
//
// orgID is a parameter rather than a context read because the vendor redemption
// is anonymous: its tenant comes from the link the token resolved, not from a
// session.
func (s *Service) pamLaunchEntryByID(ctx context.Context, entryID, orgID string) (pamLaunchEntry, PamEntryType, error) {
	var entry pamLaunchEntry
	var settingsJSON []byte
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT id, name, entry_type, COALESCE(hostname,''), COALESCE(port,0),
		       COALESCE(username,''), COALESCE(domain,''), COALESCE(url,''), settings,
		       COALESCE(vault_secret_id::text,''), COALESCE(credential_entry_id::text,''),
		       COALESCE(guacamole_connection_id,''), require_approval, record_session,
		       reach_mode, COALESCE(ziti_intercept_port,0), COALESCE(ziti_service_name,''), require_moderator,
		       rdp_cert_mode, rdp_cert_fingerprints, allow_copy, allow_paste, allow_file_transfer
		  FROM pam_entries WHERE id = $1 AND org_id = $2`, entryID, orgID).Scan(
		&entry.ID, &entry.Name, &entry.EntryType, &entry.Hostname, &entry.Port,
		&entry.Username, &entry.Domain, &entry.URL, &settingsJSON,
		&entry.VaultSecretID, &entry.CredentialEntryID,
		&entry.GuacConnectionID, &entry.RequireApproval, &entry.RecordSession,
		&entry.ReachMode, &entry.ZitiInterceptPort, &entry.ZitiServiceName, &entry.RequireModerator,
		&entry.Policy.RDPCertMode, &entry.Policy.RDPCertFingerprints,
		&entry.Policy.AllowCopy, &entry.Policy.AllowPaste, &entry.Policy.AllowFileTransfer,
	); err != nil {
		return entry, PamEntryType{}, err
	}
	entry.Settings = decodePamSettings(settingsJSON)

	typeInfo, typeOK := pamEntryTypeByName[entry.EntryType]
	if !typeOK || typeInfo.Kind != "session" {
		return entry, PamEntryType{}, errPamEntryNotLaunchable
	}
	return entry, typeInfo, nil
}
