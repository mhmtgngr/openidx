// Package access — PAM entry launch: passwordless brokered sessions.
//
// The "connect without a password" path of the RDM-parity PAM module
// (pam_entries.go). A launchable entry (rdp/ssh/vnc/telnet) resolves its
// credential server-side — its own vault secret or the linked credential
// entry's — and the plaintext is injected straight into the per-entry
// Guacamole connection. The browser only ever receives a connect URL: the
// user lands inside the remote session without seeing, typing, or being able
// to copy the target credential. Every launch is ACL-checked, optionally
// approval-gated, ledgered in pam_entry_sessions, optionally recorded, and
// audited.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// remoteAppSecretArgRE matches credential-looking tokens in a RemoteApp
// command line. RDP passes remote-app-args verbatim and they are visible in the
// target's process list (Task Manager, `Get-CimInstance Win32_Process`), so a
// password placed there leaks to anyone who can see processes on the host. We
// reject the common forms and steer admins to integrated auth (e.g. SSMS `-E`,
// which authenticates as the vault-injected Windows identity — no secret in the
// args at all). Case-insensitive; matches `-P xxx`, `/password:xxx`,
// `--pass=xxx`, `pwd=xxx`, `pass=xxx`.
var remoteAppSecretArgRE = regexp.MustCompile(`(?i)(^|\s)(-{1,2}p(ass(word)?)?|/pass(word)?)([\s:=]|$)|(?i)(^|\s|;|&)(password|passwd|pwd)\s*=`)

// errRemoteAppSecretArg is returned when RemoteApp args appear to carry a
// secret. Callers surface it to the admin (on save) or the user (on launch).
var errRemoteAppSecretArg = errors.New(
	"remote-app-args must not contain a password — RDP command lines are visible in the target's process list. " +
		"Use integrated authentication instead (e.g. SSMS \"-E\"), which signs in as the injected Windows identity")

// validateRemoteAppArgs rejects credential-looking RemoteApp command-line
// arguments. Empty args are always fine.
func validateRemoteAppArgs(args string) error {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	if remoteAppSecretArgRE.MatchString(args) {
		return errRemoteAppSecretArg
	}
	return nil
}

// pamReservedGuacParams are connection parameters an entry's settings JSON may
// NOT override: injected credentials, identity fields, endpoint address,
// recording configuration, and the GFX toggle all come from the entry columns
// / server config. `disable-gfx` is reserved because RemoteApp launches must
// force it on (see forcePamRemoteAppParams) — a stored setting must never be
// able to re-enable GFX and reintroduce the GUACAMOLE-2123 blank-window bug.
// Saving an entry with one of these is refused (pam_guac_settings.go).
var pamReservedGuacParams = map[string]bool{
	"password": true, "private-key": true, "passphrase": true,
	"username": true, "domain": true,
	"hostname": true, "port": true,
	"recording-path": true, "recording-name": true, "recording-include-keys": true,
	"disable-gfx": true,
	// How guacd checks an RDP target's certificate is the entry's
	// rdp_cert_mode (migration 239), applied by applyPamSessionPolicy: a stored
	// setting must not be able to turn the check off.
	"ignore-cert": true, "cert-tofu": true, "cert-fingerprints": true,
	// What crosses the session besides the screen is the entry's allow_copy,
	// allow_paste and allow_file_transfer. These keys could turn a drive or
	// SFTP on, point it at any directory guacd can read, and open the
	// clipboard, from a free-form JSON field nothing reviewed.
	"disable-copy": true, "disable-paste": true,
	"enable-drive": true, "drive-name": true, "drive-path": true, "create-drive-path": true,
	"disable-download": true, "disable-upload": true,
	"enable-sftp": true, "sftp-hostname": true, "sftp-host-key": true, "sftp-port": true,
	"sftp-username": true, "sftp-password": true, "sftp-private-key": true, "sftp-passphrase": true,
	"sftp-public-key": true, "sftp-directory": true, "sftp-root-directory": true,
	"sftp-server-alive-interval": true, "sftp-disable-download": true, "sftp-disable-upload": true,
	// guacd writes recordings and typescripts where these say; both are the
	// server's (recording-path above, typescript-* from pamTypescriptParams).
	"create-recording-path": true, "recording-write-existing": true,
	"typescript-path": true, "typescript-name": true, "create-typescript-path": true,
	"typescript-write-existing":   true,
	"recording-include-clipboard": true,
	// These send guacd somewhere other than the entry's hostname and port: a
	// broker's or preconnection's choice of machine, a VNC repeater, a
	// connection guacd waits for, a Kerberos server, a Kubernetes pod.
	"load-balance-info": true, "preconnection-id": true, "preconnection-blob": true,
	"dest-host": true, "dest-port": true, "reverse-connect": true, "listen-timeout": true,
	"kdc-url": true, "kerberos-cache": true,
	"use-ssl": true, "ca-cert": true, "client-cert": true, "client-key": true,
	"namespace": true, "pod": true, "container": true, "exec-command": true,
	// Wake-on-LAN sends packets from the broker's own network.
	"wol-send-packet": true, "wol-mac-addr": true, "wol-broadcast-addr": true,
	"wol-udp-port": true, "wol-wait-time": true,
	// VNC audio comes from a PulseAudio server guacd connects to; with no
	// server named, the broker's own.
	"enable-audio": true, "audio-servername": true,
	// Ways around the entry's session policy: a printed PDF is a download,
	// a static channel carries whatever the target sends, and disable-auth
	// drops the RDP authentication.
	"enable-printing": true, "printer-name": true, "static-channels": true, "disable-auth": true,
	"sftp-timeout": true,
}

// pamRecordingExcludeParams leave things out of a recording. A recorded
// session is never sent them; without a recording they do nothing.
var pamRecordingExcludeParams = map[string]bool{
	"recording-exclude-output": true, "recording-exclude-mouse": true, "recording-exclude-touch": true,
}

// pamTypescriptSuffix names an SSH session's text transcript beside its
// graphical recording: <recording>.typescript, and guacd's own
// <recording>.typescript.timing. The sealer, the retention purge and the
// download find the companions from the recording path, so the transcript is
// sealed, purged and audited exactly when the recording is.
const pamTypescriptSuffix = ".typescript"

// pamTypescriptFiles is a recording's text-transcript companions.
func pamTypescriptFiles(recordingFile string) []string {
	return []string{recordingFile + pamTypescriptSuffix, recordingFile + pamTypescriptSuffix + ".timing"}
}

// pamTypescriptParams asks guacd for a text transcript of a recorded SSH
// session: what was typed and what the shell printed, searchable without
// replaying the screen. A typescript holds whatever crossed the terminal, so
// it is written only when the session is recorded, into the recording's own
// directory, and handled as the recording is.
func pamTypescriptParams(params map[string]string, protocol string, record bool, recordingPath, recordingName string) {
	if !record || protocol != "ssh" || recordingPath == "" {
		return
	}
	params["typescript-path"] = recordingPath
	params["typescript-name"] = recordingName + pamTypescriptSuffix
}

// pamSessionPolicy is what an entry allows a session to do besides show its
// screen, and how its RDP certificate is checked (migration 239).
type pamSessionPolicy struct {
	RDPCertMode         string
	RDPCertFingerprints []string
	AllowCopy           bool
	AllowPaste          bool
	AllowFileTransfer   bool
}

// Values of pam_entries.rdp_cert_mode.
const (
	pamRDPCertVerify = "verify"
	pamRDPCertPin    = "pin"
	pamRDPCertIgnore = "ignore"
)

// applyPamSessionPolicy writes the policy's broker parameters over params.
// It runs after the settings, the credential and the recording, and before
// the external-user hardening (which can only close more), so no stored
// setting can open a channel the entry does not allow or turn off the
// certificate check.
//
// RDP certificate: guacd 1.6.0 checks the target's certificate unless told
// not to. 'verify' sends nothing, so the check stands; 'pin' sends the
// fingerprints, and guacd refuses any certificate not among them; 'ignore'
// sends ignore-cert. A 'pin' with no fingerprint is treated as 'verify',
// never as 'ignore'.
//
// The check is only made on a TLS leg. Against a target that offers only
// standard RDP security, guacd with security "any" (and with security unset,
// which is "any") connected and painted with no certificate looked at, so a
// man in the middle that offers standard RDP security would step around both
// 'verify' and 'pin'. Those modes therefore keep the entry's security only
// when it is one of the TLS-based ones and send "nla" otherwise; 'ignore'
// leaves it as the entry has it.
//
// Clipboard and file transfer are written for every protocol whether allowed
// or not, so a session's parameters always say both.
func applyPamSessionPolicy(params map[string]string, protocol string, pol pamSessionPolicy) {
	if protocol == "rdp" {
		delete(params, "ignore-cert")
		delete(params, "cert-fingerprints")
		delete(params, "cert-tofu")
		switch pol.RDPCertMode {
		case pamRDPCertIgnore:
			params["ignore-cert"] = "true"
		default: // verify, pin, and anything unrecognised
			if !pamRDPTLSSecurity[params["security"]] {
				params["security"] = "nla"
			}
			if pol.RDPCertMode == pamRDPCertPin {
				if fps := pamCertFingerprintsParam(pol.RDPCertFingerprints); fps != "" {
					params["cert-fingerprints"] = fps
				}
			}
		}
	}
	params["disable-copy"] = strconv.FormatBool(!pol.AllowCopy)
	params["disable-paste"] = strconv.FormatBool(!pol.AllowPaste)
	if pol.AllowFileTransfer {
		// Drive redirection (RDP) or SFTP (SSH), in guacd's own per-session
		// directory: the path is never the entry's to choose.
		switch protocol {
		case "rdp":
			params["enable-drive"] = "true"
			params["drive-name"] = "OpenIDX"
			params["drive-path"] = "/tmp/guac-drive/${GUAC_USERNAME}"
			params["create-drive-path"] = "true"
		case "ssh":
			params["enable-sftp"] = "true"
		}
		return
	}
	params["enable-drive"] = "false"
	params["enable-sftp"] = "false"
	params["disable-download"] = "true"
	params["disable-upload"] = "true"
	params["sftp-disable-download"] = "true"
	params["sftp-disable-upload"] = "true"
}

// pamRDPTLSSecurity are the RDP security modes whose leg to the target is
// TLS, so the certificate check has something to check.
var pamRDPTLSSecurity = map[string]bool{"nla": true, "nla-ext": true, "tls": true}

// pamCertFingerprintRE is one pinned certificate fingerprint as guacd and
// xfreerdp's /cert:fingerprint take it: a hash name, a colon, and the digest
// as colon-separated hex pairs.
var pamCertFingerprintRE = regexp.MustCompile(`^(sha256|sha384|sha512):[0-9a-f]{2}(:[0-9a-f]{2})+$`)

// normalizePamCertFingerprint lower-cases a fingerprint and checks its form.
// sha1 and md5 are refused: a pin is only as strong as its hash.
func normalizePamCertFingerprint(fp string) (string, bool) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	return fp, pamCertFingerprintRE.MatchString(fp)
}

// pamCertFingerprintsParam joins the valid fingerprints for guacd's
// cert-fingerprints parameter, dropping any that is malformed.
func pamCertFingerprintsParam(fps []string) string {
	var ok []string
	for _, fp := range fps {
		if n, valid := normalizePamCertFingerprint(fp); valid {
			ok = append(ok, n)
		}
	}
	return strings.Join(ok, ",")
}

// forcePamRemoteAppParams applies the server-mandated overrides for RemoteApp
// (single published Windows application) launches. Guacamole 1.6.0 enables the
// RDP Graphics Pipeline (GFX) by default, but RemoteApp windows fail to repaint
// with GFX on (GUACAMOLE-2123). Whenever a launch is a RemoteApp — signalled by
// a non-empty `remote-app` parameter — we force `disable-gfx=true` server-side.
// `disable-gfx` is in pamReservedGuacParams so stored settings can never turn
// it back on. No-op for full-desktop RDP, which keeps GFX for responsiveness.
func forcePamRemoteAppParams(params map[string]string) {
	if params["remote-app"] != "" {
		params["disable-gfx"] = "true"
	}
}

// buildPamGuacParams assembles the Guacamole parameters for a PAM entry
// launch. Layering (later wins): protocol extras from entry settings →
// identity (username/domain) → injected credential (password, or private-key
// for ssh_key secrets) → guacd recording parameters. Reserved keys in
// settings are dropped so stored settings can never leak, replace, or
// redirect the injected credential or the recording.
func buildPamGuacParams(secretType, username, domain string, cred []byte, settings map[string]interface{}, record bool, recordingPath, recordingName string) map[string]string {
	params := map[string]string{}
	for k, v := range settings {
		if pamReservedGuacParams[k] {
			continue
		}
		if sv, ok := v.(string); ok && sv != "" {
			params[k] = sv
		}
	}
	if username != "" {
		params["username"] = username
	}
	if domain != "" {
		params["domain"] = domain
	}
	if len(cred) > 0 {
		if secretType == "ssh_key" {
			params["private-key"] = string(cred)
		} else {
			params["password"] = string(cred)
		}
	}
	if record {
		params["recording-path"] = recordingPath
		params["recording-name"] = recordingName
		params["recording-include-keys"] = "true"
		// What a recording holds is not the entry's to thin out.
		for k := range pamRecordingExcludeParams {
			delete(params, k)
		}
	}
	// RemoteApp launches must run with GFX disabled (GUACAMOLE-2123); applied
	// after the settings/credential layering so nothing can override it.
	forcePamRemoteAppParams(params)
	return params
}

// pamLaunchTarget is the credential resolution result for a launch: which
// vault secret to inject and under which account identity.
type pamLaunchTarget struct {
	SecretID string
	Username string
	Domain   string
}

// resolvePamLaunchTarget picks the credential source for an entry: the linked
// credential entry when set (its username/domain override empty entry
// fields), otherwise the entry's own secret and identity columns.
func (s *Service) resolvePamLaunchTarget(ctx context.Context, orgID string, entry *pamLaunchEntry) (pamLaunchTarget, error) {
	target := pamLaunchTarget{
		SecretID: entry.VaultSecretID,
		Username: entry.Username,
		Domain:   entry.Domain,
	}
	if entry.CredentialEntryID == "" {
		return target, nil
	}
	var credSecretID, credUsername, credDomain string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT COALESCE(vault_secret_id::text,''), COALESCE(username,''), COALESCE(domain,'')
		  FROM pam_entries WHERE id = $1 AND org_id = $2`,
		entry.CredentialEntryID, orgID).Scan(&credSecretID, &credUsername, &credDomain)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return target, errors.New("linked credential entry not found")
		}
		return target, err
	}
	target.SecretID = credSecretID
	if credUsername != "" {
		target.Username = credUsername
	}
	if credDomain != "" {
		target.Domain = credDomain
	}
	return target, nil
}

// pamLaunchEntry carries the pam_entries columns the launch path needs.
type pamLaunchEntry struct {
	ID                string
	Name              string
	EntryType         string
	Hostname          string
	Port              int
	Username          string
	Domain            string
	URL               string
	Settings          map[string]interface{}
	VaultSecretID     string
	CredentialEntryID string
	GuacConnectionID  string
	RequireApproval   bool
	RecordSession     bool
	// RequireModerator: a session on the entry waits until a moderator has
	// joined to watch it (entry_moderation.go).
	RequireModerator  bool
	ReachMode         string
	ZitiInterceptPort int
	// ZitiServiceName is the overlay service of a ziti-reach entry.
	ZitiServiceName string
	// AdminBypass names the gates this launch passed only because the caller
	// is an administrator ("grant", "approval"); empty otherwise. Set by the
	// launch handler, never loaded, and carried to pam.entry_connected.
	AdminBypass []string
	// External is set by the launch handler when the caller is an external
	// user (pinExternalPamPolicy), never loaded: the session gets its own
	// broker connection and identity, is recorded, and runs hardened (I5, I7).
	External bool
	// ModerationID is the moderation this launch claimed, set by
	// claimPamModeration and never loaded. The session row records it, so
	// its moderator watches and ends that session and no other.
	ModerationID string
	// Policy is how the session checks an RDP certificate and what it lets
	// cross besides the screen (migration 239).
	Policy pamSessionPolicy
	// SessionID, when set, is the id the ledger row is written with: a gated
	// session's one-time login names its row before the row exists.
	SessionID string
}

// pamAdminBypass names the gates an administrator's launch of entry passes
// only because the caller is an administrator: "grant" when no connect grant
// (user, role or group) would have admitted them, "approval" when the entry
// requires an approval, which administrators never spend.
//
// Administrators pass both gates on every launch path, and the audit event
// said nothing about it: an administrator connecting to an entry nobody
// granted them read the same as an operator using their grant. Called only
// for administrators. A failed grant lookup counts as a bypass, so an error
// records the bypass rather than hiding it.
func (s *Service) pamAdminBypass(ctx context.Context, orgID string, entry *pamLaunchEntry, userID string, roles []string) []string {
	gates := []string{}
	allowed, err := s.pamEntryAllowed(ctx, orgID, entry.ID, userID, roles, "connect")
	if err != nil {
		s.logger.Warn("pamAdminBypass: grant lookup failed; recording the launch as a grant bypass",
			zap.String("entry_id", entry.ID), zap.Error(err))
		allowed = false
	}
	if !allowed {
		gates = append(gates, "grant")
	}
	if entry.RequireApproval {
		gates = append(gates, "approval")
	}
	return gates
}

// dialTarget returns the host:port guacd should open the protocol connection
// to. It is for guacd only: the service's own SSH connections go through
// dialPamTargetSSH. In ziti reach mode this is the broker's Ziti intercept address (the
// ziti-tunnel carries it over the overlay to the edge-router-hosted target); in
// direct mode it is the entry's real target. ok is false for a ziti entry with
// no intercept port: it has no overlay address, and the real target is never a
// stand-in for one.
//
// The intercept host is a NON-loopback Ziti IP (pamZitiInterceptHost) rather
// than 127.0.0.1: ziti-edge-tunnel runs in TUN mode and cannot intercept
// loopback traffic (the kernel short-circuits 127.0.0.0/8 before it reaches the
// tun device), so guacd dialing 127.0.0.1 got connection-refused. Dialing a
// tun-routed address lets the tunnel capture it and dial the service. The
// per-entry intercept config must advertise this same address.
func (e *pamLaunchEntry) dialTarget() (host string, port int, ok bool) {
	if e.ReachMode != "ziti" {
		return e.Hostname, e.Port, true
	}
	if e.ZitiInterceptPort <= 0 {
		return "", 0, false
	}
	return pamZitiInterceptHost, e.ZitiInterceptPort, true
}

// handlePamConnect — POST /pam/entries/:id/connect (connect grant or admin).
//
// Passwordless launch: resolves the entry's credential inside the service,
// pushes it into the per-entry Guacamole connection, and returns only the
// connect URL. Website entries return their URL (no brokering). 403s when a
// required approval is missing — the UI then offers "request access".
//
// A click that came from an assistant card names the card (X-Assist-Intent):
// a card that is not the caller's own, offered and unexpired card for this
// entry is refused before any gate runs, and a launch that succeeds spends it
// and records it on the session. The card authorizes nothing; every gate
// below applies to it as to any click.
func (s *Service) handlePamConnect(c *gin.Context) {
	entryID := c.Param("id")
	hooks := pamConnectHooks{}
	if org, err := orgctx.From(c.Request.Context()); err == nil {
		intent, ok := s.checkIntent(c, org.ID, c.GetString("user_id"), intentConnect, "pam:"+entryID)
		if !ok {
			return
		}
		if intent != "" {
			spend := func(c *gin.Context, sessionID string) { s.spendIntentOnSession(c, org.ID, intent, sessionID) }
			hooks.AfterLaunch = func(c *gin.Context, _ *pamLaunchEntry, res *pamSessionResult) { spend(c, res.SessionID) }
			hooks.AfterURL = spend
		}
	}
	s.connectPamEntry(c, entryID, hooks)
}

// pamConnectHooks let a caller that reaches the entry path from elsewhere (the
// route-based Guacamole connect) add its own gate and ledger around the launch
// without a second copy of the decision.
type pamConnectHooks struct {
	// BeforeLaunch runs after every gate of the entry path has passed and
	// before a credential is resolved. Returning false means the hook has
	// written the response and the launch does not happen.
	BeforeLaunch func(c *gin.Context, entry *pamLaunchEntry) bool
	// AfterLaunch runs once the session is brokered and ledgered.
	AfterLaunch func(c *gin.Context, entry *pamLaunchEntry, res *pamSessionResult)
	// AfterURL runs when a website entry's launch is recorded, before its URL
	// is handed back (that branch brokers nothing, so AfterLaunch never runs).
	AfterURL func(c *gin.Context, sessionID string)
	// Response is merged into the success body.
	Response gin.H
}

// refuseForeignBrokerIdentity refuses a brokered launch by someone of another
// organization (a platform administrator working in this one) where the broker
// runs per-user accounts: an account is made for a user of the entry's
// organization only, and none is mapped across organizations.
func (s *Service) refuseForeignBrokerIdentity(c *gin.Context, orgID, userID string, entry *pamLaunchEntry) bool {
	broker := s.brokerFor(entry.ReachMode)
	if broker == nil || !broker.perUserIdentities || userID == "" {
		return false
	}
	var member bool
	if err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT EXISTS (SELECT 1 FROM users WHERE id::text = $1 AND org_id = $2)`, userID, orgID).Scan(&member); err != nil {
		s.logger.Error("launch: organization membership check failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check permissions"})
		return true
	}
	if member {
		return false
	}
	s.logAuditEvent(c, "pam.launch_denied", entry.ID, "pam_entry", map[string]interface{}{
		"entry_id": entry.ID, "user_id": userID, "code": codeBrokerIdentityOtherOrg,
	})
	c.JSON(http.StatusForbidden, gin.H{"error": "your account belongs to another organization, and this session broker runs each session " +
		"under an account of the organization's own users; sign in with an account of this organization to connect",
		"code": codeBrokerIdentityOtherOrg})
	return true
}

const codeBrokerIdentityOtherOrg = "broker_identity_other_organization"

// connectPamEntry is the entry launch: ACL, approval, overlay check, then the
// shared launch core. handlePamConnect is this with no hooks; the route-based
// connect adds its moderation gate and its own session ledger through them.
func (s *Service) connectPamEntry(c *gin.Context, entryID string, hooks pamConnectHooks) {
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
	pinExternalPamPolicy(&entry, caller)
	pol := s.pamPolicyFor(ctx, org.ID)
	pinOrgPamPolicy(&entry, caller, pol)

	if isAdmin {
		entry.AdminBypass = s.pamAdminBypass(ctx, org.ID, &entry, userID, pamCallerRoles(c))
	} else {
		allowed, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, userID, pamCallerRoles(c), "connect")
		if aclErr != nil {
			s.logger.Error("connectPamEntry: ACL check failed", zap.Error(aclErr))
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
	if typeInfo.Protocol != "" && s.refuseForeignBrokerIdentity(c, org.ID, userID, &entry) {
		return
	}
	if s.refuseClosedTarget(c, org.ID, caller, entryID) {
		return
	}
	// A live, compliant device behind the person (PAM_DEVICE_GATE), asked
	// before anything below can spend an approval or touch a credential.
	if s.refuseNoLiveDevice(c, org.ID, caller, entryID) {
		return
	}

	// Does this launch stay on the overlay? Asked before the approval gate, so
	// a refusal does not spend an approval, before the website short-circuit,
	// and before launchPamSession resolves a credential, because a refusal
	// must not have decrypted a vault secret on its way to being refused — and
	// because the website path never reaches launchPamSession at all, so a
	// check placed there would miss the one entry type that brokers nothing.
	// An external user's launch is held to it whatever PAM_REQUIRE_ZTNA says.
	if v := s.checkPamZTNA(c, org.ID, userID, entryID, entry.ReachMode, typeInfo.Protocol, caller.External); v.Refuse {
		c.JSON(http.StatusForbidden, gin.H{"error": v.Reason, "code": v.Code})
		return
	}
	if s.refuseExternalLaunch(c, &entry) {
		return
	}
	// Asked before an approval is spent; launchPamSession asks it again, for
	// every path that brokers a session.
	if typeInfo.Protocol != "" && s.refuseEntryTarget(c, &entry, userID) {
		return
	}
	// The moderation gate, asked before the approval gate so a launch that
	// has to wait for its moderator does not spend an approval.
	if s.refuseUnmoderatedLaunch(c, org.ID, &entry, userID) {
		return
	}

	// Approval gate — single-use, atomically consumed. Admins (the approvers)
	// bypass their own gate; an external user always needs one (I5).
	spent := "" // the approval to give back if no session comes of it
	defer func() { s.releasePamApproval(ctx, org.ID, spent) }()
	if entry.RequireApproval && !isAdmin {
		consumed, gateErr := s.checkAndConsumePamApproval(ctx, entryID, userID)
		if gateErr != nil {
			s.logger.Error("connectPamEntry: approval check failed", zap.Error(gateErr))
			c.JSON(http.StatusForbidden, gin.H{"error": "session requires approval"})
			return
		}
		if spent = consumed; spent == "" {
			c.JSON(http.StatusForbidden, gin.H{"error": "session requires approval", "approval_required": true})
			return
		}
	}

	if hooks.BeforeLaunch != nil && !hooks.BeforeLaunch(c, &entry) {
		return
	}

	// Website entries: no brokering — hand back the URL. The password (if
	// any) stays in the vault, retrievable only via the audited reveal path.
	if typeInfo.Protocol == "" {
		sessionID := s.recordPamLaunch(c, org.ID, &entry, "", "", false, "", "")
		spent = ""
		if hooks.AfterURL != nil {
			hooks.AfterURL(c, sessionID)
		}
		c.JSON(http.StatusOK, gin.H{"launch_type": "url", "url": entry.URL, "entry_id": entryID})
		return
	}

	// The launch spends the moderation it waited for; one moderation admits
	// one session.
	if !s.claimPamModeration(c, org.ID, &entry, userID) {
		return
	}

	// Everything from broker selection onward is the shared launch core, reused
	// by the Windows-app launch path.
	res, fail := s.launchPamSession(c, org.ID, &entry, typeInfo.Protocol, nil, "pam-"+entry.ID, entry.GuacConnectionID,
		func(ctx context.Context, connID string) {
			if _, err := s.db.Pool.Exec(ctx,
				`UPDATE pam_entries SET guacamole_connection_id = $1, updated_at = NOW() WHERE id = $2 AND org_id = $3`,
				connID, entry.ID, org.ID); err != nil {
				s.logger.Warn("connectPamEntry: persist connection id failed", zap.Error(err))
			}
			// A route's connection record follows its entry on the direct broker.
			if entry.ReachMode != "ziti" {
				if _, err := s.db.Pool.Exec(ctx, `
					UPDATE guacamole_connections gc SET guacamole_connection_id = $1, updated_at = NOW()
					  FROM pam_entries e
					 WHERE e.id = $2 AND e.org_id = $3 AND gc.route_id = e.proxy_route_id AND gc.org_id = e.org_id`,
					connID, entry.ID, org.ID); err != nil {
					s.logger.Warn("connectPamEntry: persist the route's connection id failed", zap.Error(err))
				}
			}
		})
	if fail != nil {
		s.releasePamModeration(org.ID, &entry)
		fail.writeJSON(c)
		return
	}
	spent = ""
	if hooks.AfterLaunch != nil {
		hooks.AfterLaunch(c, &entry, res)
	}

	body := gin.H{
		"launch_type":         "guacamole",
		"connect_url":         res.ConnectURL,
		"connection_id":       res.ConnID,
		"entry_id":            entryID,
		"session_id":          res.SessionID,
		"credential_injected": res.Injected,
		"recorded":            entry.RecordSession,
		"reach_mode":          entry.ReachMode,
	}
	if entry.External {
		body["session_policy"] = externalSessionPolicy(pol)
	}
	if wm := s.pamWatermarkFor(ctx, org.ID, userID, res.SessionID, entry.External, pol); wm != nil {
		body["watermark"] = wm
	}
	for k, v := range hooks.Response {
		body[k] = v
	}
	c.JSON(http.StatusOK, body)
}

// pamSessionResult is the outcome of a successful brokered launch.
type pamSessionResult struct {
	ConnectURL string
	ConnID     string
	SessionID  string
	Injected   bool
	GuacUser   string
	// RecordingPath is the file guacd writes when the entry records, else "".
	RecordingPath string
}

// pamLaunchFailure is why a brokered launch did not happen.
//
// The launch core used to answer its own failures with c.JSON. Two of its three
// callers were JSON APIs, so that was right for them and wrong for the third:
// `GET /temp-access/:token` (since retired) was an HTML route an outside party
// opened in a browser, and a vendor whose broker was misconfigured got a raw object
// reading {"error":"the OpenZiti PAM broker is not configured"} — a page that
// is both unusable and a description of this deployment's internals to somebody
// with no account here.
//
// So the core decides WHAT failed and each caller decides how to say it: the
// authenticated APIs render Message and Code, the anonymous page renders
// neither. Returning the failure rather than writing it is also what makes the
// distinction impossible to forget — a caller cannot ignore a value the
// compiler makes it name.
type pamLaunchFailure struct {
	Status int
	// Code is stable and machine-readable. It reaches an authenticated caller
	// and the server log; never the anonymous redemption page.
	Code string
	// Message is operator-facing detail, on the same terms as Code.
	Message string
}

// writeJSON answers an authenticated caller, which is entitled to the detail.
func (f *pamLaunchFailure) writeJSON(c *gin.Context) {
	body := gin.H{"error": f.Message}
	if f.Code != "" {
		body["code"] = f.Code
	}
	c.JSON(f.Status, body)
}

// launchPamSession runs the post-gate brokered-launch core shared by
// entry-connect (handlePamConnect) and Windows-app launch (handleWindowsAppLaunch):
// broker selection → credential resolution → vault decrypt → params (entry
// settings + extraSettings, with RemoteApp GFX forcing) → Guacamole connection
// (named connName, id persisted via persistConnID) → connect URL → session
// ledger. The caller has already loaded the host `entry` and passed ACL +
// approval (+ placement for apps).
//
// extraSettings are server-controlled parameters merged over the entry's stored
// settings (the RemoteApp keys for an app launch); connName is the deterministic
// Guacamole connection name; existingConnID is the id a prior launch persisted.
//
// Returns (result, true) on success. On any failure it has already written the
// error response to c and returns (nil, false) — the caller just returns.
func (s *Service) launchPamSession(
	c *gin.Context, orgID string, entry *pamLaunchEntry, protocol string,
	extraSettings map[string]string, connName, existingConnID string,
	persistConnID func(ctx context.Context, connID string),
) (*pamSessionResult, *pamLaunchFailure) {
	ctx := c.Request.Context()
	userID := c.GetString("user_id")

	// Route to the broker matching the connection's per-entry choice: the
	// dedicated OpenZiti broker for reach_mode='ziti' (its guacd rides the
	// overlay), the direct broker otherwise. Fail closed when that broker isn't
	// configured — never launch a ziti connection through the direct broker
	// (it can't see the overlay loopback ports) or vice-versa.
	broker := s.brokerFor(entry.ReachMode)
	if broker == nil {
		if entry.ReachMode == "ziti" {
			return nil, &pamLaunchFailure{http.StatusServiceUnavailable,
				"ziti_broker_unconfigured", "the OpenZiti PAM broker is not configured"}
		}
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable,
			"broker_unconfigured", "no session broker is configured"}
	}
	// A ziti-reach entry also needs a live overlay to carry the target hop;
	// without it the loopback intercept dials nothing. Fail closed with a code.
	if entry.ReachMode == "ziti" && s.ziti() == nil {
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "ziti_unavailable",
			"OpenZiti overlay is unavailable for this Ziti-reach connection"}
	}
	dialHost, dialPort, ok := entry.dialTarget()
	if !ok {
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "ziti_intercept_unassigned",
			"this entry has no OpenZiti intercept port; disable and enable its Ziti reach again"}
	}
	if f := pamEntryTargetFailure(ctx, entry); f != nil {
		return nil, f
	}
	// An external user's session (I5, I7). The launch paths asked this before
	// spending an approval; asked again here because this core is what every
	// path shares. The session gets a broker connection of its own, never the
	// entry's shared one: its parameters are what make it the session I7
	// describes, and the shared connection's are rewritten by whoever launches
	// next, before this user's browser has opened it.
	if _, refusal := s.externalLaunchRefusal(entry); refusal != nil {
		if errors.Is(refusal, externalid.ErrBrokerIdentityRequired) {
			return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "external_broker_identity_required", refusal.Error()}
		}
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "external_recording_unavailable", refusal.Error()}
	}
	if entry.External {
		connName, existingConnID, persistConnID = connName+"-x-"+userID, "", nil
	}
	// An SSH session on an entry with command rules goes through the gate, on
	// a broker connection of its own, or not at all.
	gate, refusal := s.planSSHGate(c, orgID, userID, entry, protocol, broker)
	if refusal != nil {
		return nil, refusal
	}
	if gate != nil {
		connName, existingConnID, persistConnID = connName+"-g-"+userID, "", nil
	}

	// Resolve the credential source (own secret or linked credential entry).
	target, err := s.resolvePamLaunchTarget(ctx, orgID, entry)
	if err != nil {
		s.logger.Warn("launchPamSession: credential resolution failed",
			zap.String("entry_id", logsafe.Clean(entry.ID)), zap.Error(err))
		return nil, &pamLaunchFailure{http.StatusConflict, "credential_unresolved", err.Error()}
	}

	// Decrypt server-side. The plaintext never enters any response or log.
	var cred []byte
	var secretType string
	// The gate reads the credential itself, so that a gated session's never
	// reaches the broker.
	if target.SecretID != "" && s.vaultSvc != nil && gate == nil {
		bctx := orgctx.WithBypassRLS(ctx)
		cred, err = s.vaultSvc.Use(bctx, orgID, target.SecretID)
		if err != nil {
			s.logger.Warn("launchPamSession: vault credential unavailable",
				zap.String("secret_id", target.SecretID), zap.Error(err))
			return nil, &pamLaunchFailure{http.StatusForbidden, "credential_unavailable",
				"credential unavailable"}
		}
		// bctx carries an explicit bypass, so the tenant term is the only scoping
		// on this read; the directive it replaces named the bypass as the reason.
		_ = s.db.Pool.QueryRow(bctx,
			`SELECT type FROM vault_secrets WHERE id=$1 AND org_id=$2`, target.SecretID, orgID).Scan(&secretType)
	}

	recName := fmt.Sprintf("pam-%s-%d", entry.ID, time.Now().UnixMilli())
	recPath := ""
	recFile := ""
	if entry.RecordSession {
		recPath = s.config.GuacamoleRecordingPath
		recFile = filepath.Join(recPath, recName)
	}

	// Merge server-controlled extraSettings over the entry's stored settings so
	// reserved-key filtering AND RemoteApp GFX forcing (buildPamGuacParams)
	// apply uniformly to app-derived params.
	settings := entry.Settings
	if len(extraSettings) > 0 {
		settings = make(map[string]interface{}, len(entry.Settings)+len(extraSettings))
		for k, v := range entry.Settings {
			settings[k] = v
		}
		for k, v := range extraSettings {
			settings[k] = v
		}
	}

	params := buildPamGuacParams(secretType, target.Username, target.Domain, cred,
		settings, entry.RecordSession, recPath, recName)
	applyPamSessionPolicy(params, protocol, entry.Policy)
	if entry.ReachMode == "ziti" {
		// A gateway would take the session off the overlay.
		dropPamGatewayParams(params)
	}
	pamTypescriptParams(params, protocol, entry.RecordSession, recPath, recName)
	if entry.External {
		hardenExternalGuacParams(params)
	}
	injected := len(cred) > 0
	// Zero the plaintext immediately after buildPamGuacParams copies it into
	// the params map (string copies are GC-managed; same caveat as M3).
	for i := range cred {
		cred[i] = 0
	}
	if protocol == "ssh" && gate == nil {
		if err := pinPamGuacHostKey(params, settings, dialHost, dialPort); err != nil {
			s.logger.Warn("launchPamSession: the entry's ssh host key pin cannot be used",
				logsafe.String("entry_id", entry.ID), logsafe.String("error", err.Error()))
			return nil, &pamLaunchFailure{http.StatusConflict, "host_key_unusable", err.Error()}
		}
		if s.config != nil && s.config.PAMSSHRequireHostKey {
			if pin, err := pamSSHPin(settings); err != nil || pin == "" {
				s.logger.Warn("launchPamSession: refused, entry pins no ssh host key and PAM_SSH_REQUIRE_HOST_KEY is on",
					logsafe.String("entry_id", entry.ID))
				return nil, &pamLaunchFailure{http.StatusConflict, "host_key_required", "this entry has no pinned SSH host key"}
			}
		}
	}

	if gate != nil {
		var err error
		if dialHost, dialPort, err = gate.apply(ctx, params, entry); err != nil {
			s.logger.Error("launchPamSession: could not issue a gate login",
				zap.String("entry_id", logsafe.Clean(entry.ID)), zap.Error(err))
			return nil, &pamLaunchFailure{http.StatusInternalServerError, "session_prepare_failed",
				"failed to prepare session"}
		}
		injected = target.SecretID != ""
	}
	var connID string
	if entry.External || gate != nil {
		connID, err = s.ensureExternalGuacConnection(ctx, connName, protocol, dialHost, dialPort, params, broker)
	} else {
		var routeNames []string
		if existingConnID != "" && broker == s.guacamoleClient {
			routeNames = s.routeConnectionNames(ctx, orgID, entry.ID)
		}
		connID, err = s.ensureGuacConnection(ctx, connName, existingConnID, protocol, dialHost, dialPort, params, broker, persistConnID, routeNames...)
	}
	if err != nil {
		s.logger.Error("launchPamSession: guacamole connection failed",
			zap.String("entry_id", logsafe.Clean(entry.ID)), zap.Error(err))
		return nil, &pamLaunchFailure{http.StatusInternalServerError, "session_prepare_failed",
			"failed to prepare session"}
	}

	if injected {
		s.logAuditEvent(c, "pam.credential_injected", entry.ID, "pam_entry",
			map[string]interface{}{
				"entry_id":  entry.ID,
				"secret_id": target.SecretID,
				"user_id":   userID,
				// Credential value intentionally omitted.
			})
	}

	// Build the browser URL before recording the launch so the per-user Guacamole
	// identity (if enabled) can be persisted on the session row for later revoke.
	connectURL, guacUser, urlErr := s.connectURLForBroker(ctx, broker, orgID, userID, connID, realClientIP(c))
	if urlErr != nil {
		s.logger.Warn("launchPamSession: the per-user broker identity could not be set up",
			zap.String("entry_id", logsafe.Clean(entry.ID)), logsafe.String("user_id", userID), zap.Error(urlErr))
		code := "broker_identity_unavailable"
		if entry.External {
			code = externalid.Code(externalid.ErrBrokerIdentityRequired)
		}
		s.logAuditEvent(c, "pam.launch_denied", entry.ID, "pam_entry", map[string]interface{}{
			"entry_id": entry.ID, "user_id": userID, "code": code, "external": entry.External,
		})
		switch {
		case entry.External:
			return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "external_broker_identity_required",
				externalid.ErrBrokerIdentityRequired.Error()}
		case gate != nil:
			return nil, gateRefused("the per-user broker identity could not be set up")
		}
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable, code,
			"your account on the session broker could not be set up, so the session was not opened"}
	}
	if gate != nil {
		// The shared token opens every connection on the broker, including one
		// that reaches this entry's target without the gate.
		if guacUser == "" {
			return nil, gateRefused("the per-user broker identity could not be set up")
		}
		if err := s.closeDirectSSHConnections(ctx, broker, entry, guacUser); err != nil {
			s.logger.Error("launchPamSession: could not close the entry's direct broker connection",
				logsafe.String("entry_id", entry.ID), logsafe.String("error", err.Error()))
			return nil, gateRefused("the entry's direct broker connection could not be closed")
		}
	}
	if entry.External && guacUser == "" {
		// Per-user identities are off on this broker and the URL carries the
		// shared token, which opens every connection on it. It is dropped, not
		// handed to an external user.
		refusal := externalid.ErrBrokerIdentityRequired
		s.logAuditEvent(c, "pam.launch_denied", entry.ID, "pam_entry", map[string]interface{}{
			"entry_id": entry.ID, "user_id": userID, "code": externalid.Code(refusal), "external": true,
		})
		return nil, &pamLaunchFailure{http.StatusServiceUnavailable, "external_broker_identity_required", refusal.Error()}
	}

	sessionID := s.recordPamLaunch(c, orgID, entry, protocol, connID, injected, guacUser, recFile)
	// The gate admits a login only against its session row.
	if gate != nil && sessionID == "" {
		return nil, &pamLaunchFailure{http.StatusInternalServerError, "session_prepare_failed",
			"failed to prepare session"}
	}

	return &pamSessionResult{
		ConnectURL: connectURL, ConnID: connID, SessionID: sessionID,
		Injected: injected, GuacUser: guacUser, RecordingPath: recFile,
	}, nil
}

// decodePamSettings unmarshals a settings JSONB blob, tolerating NULL/garbage.
func decodePamSettings(raw []byte) map[string]interface{} {
	settings := map[string]interface{}{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &settings)
	}
	return settings
}

// ensureGuacConnection creates or refreshes a Guacamole connection by
// deterministic name with the given (credential-bearing) params, decoupled
// from any particular catalog table. The name is stable per logical target
// (pam-<entryID> for a session entry, pam-<hostID>-app-<appID> for a published
// app) so two apps on one host each get their own connection instead of
// fighting over one.
//
// existingConnID is the id persisted by a prior launch. It may be stale, or
// name a connection of the other broker (an entry moved, an app on another
// host), where it is somebody else's: it is used only if this broker's
// connection of that id carries one of the alsoNamed names. persist stores a
// changed id.
func (s *Service) ensureGuacConnection(
	ctx context.Context, name, existingConnID, protocol, dialHost string, dialPort int,
	params map[string]string, broker *GuacamoleClient, persist func(ctx context.Context, connID string),
	alsoNamed ...string,
) (string, error) {
	conns, err := broker.ListConnections(ctx)
	if err != nil {
		return "", err
	}
	id := ""
	for _, c := range conns {
		if c.Name == name {
			id = c.ID
			break
		}
		if c.ID == existingConnID && slices.Contains(alsoNamed, c.Name) {
			id = c.ID
		}
	}
	if id == "" {
		newID, cerr := broker.CreateConnection(name, protocol, dialHost, dialPort, params)
		if cerr == nil {
			id = newID
		} else if id = s.findGuacConnectionIDByName(ctx, broker, name); id == "" {
			// Not a concurrent launch having made it first.
			return "", cerr
		}
	}
	if err := broker.UpdateConnection(id, name, protocol, dialHost, dialPort, params); err != nil {
		s.logger.Warn("ensureGuacConnection: update of existing connection failed",
			zap.String("name", name), zap.Error(err))
	}
	if persist != nil && id != existingConnID {
		persist(ctx, id)
	}
	return id, nil
}

// routeConnectionNames are the names provisioning gives the connection of the
// proxy route an entry stands for, on the direct broker, until the entry's
// first launch renames it. None for any other entry.
func (s *Service) routeConnectionNames(ctx context.Context, orgID, entryID string) []string {
	var route, routeType string
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT pr.name, COALESCE(pr.route_type, '') FROM pam_entries e
		  JOIN proxy_routes pr ON pr.id = e.proxy_route_id AND pr.org_id = e.org_id
		 WHERE e.id = $1 AND e.org_id = $2`, entryID, orgID).Scan(&route, &routeType); err != nil {
		return nil
	}
	return []string{"openidx-" + routeType + "-" + route, route}
}

// ensureExternalGuacConnection gives an external user's session its own
// broker connection, created or updated with this launch's parameters, or
// fails. Unlike ensureGuacConnection it never falls back to a connection whose
// update failed: the parameters are the session's controls (I7), and a stale
// set is not this launch's.
func (s *Service) ensureExternalGuacConnection(
	ctx context.Context, name, protocol, dialHost string, dialPort int,
	params map[string]string, broker *GuacamoleClient,
) (string, error) {
	if id := s.findGuacConnectionIDByName(ctx, broker, name); id != "" {
		if err := broker.UpdateConnection(id, name, protocol, dialHost, dialPort, params); err != nil {
			return "", err
		}
		return id, nil
	}
	return broker.CreateConnection(name, protocol, dialHost, dialPort, params)
}

// findGuacConnectionIDByName returns the Guacamole identifier of the connection
// with the given name, or "" if not found or on error. Used to recover the
// deterministic pam-<entryID> connection when its id wasn't persisted.
func (s *Service) findGuacConnectionIDByName(ctx context.Context, broker *GuacamoleClient, name string) string {
	conns, err := broker.ListConnections(ctx)
	if err != nil {
		s.logger.Warn("findGuacConnectionIDByName: list connections failed", zap.Error(err))
		return ""
	}
	for _, c := range conns {
		if c.Name == name {
			return c.ID
		}
	}
	return ""
}

// recordPamLaunch writes the pam_entry_sessions ledger row, bumps the entry's
// launch counters, and emits the pam.entry_connected audit event. Best-effort:
// a ledger failure must not block the session. Returns the session row id.
//
// The row records the gates an administrator passed only by being one
// (admin_bypass, migration v217), so the lifecycle sweep can tell a session a
// grant opened, which ends with the grant, from one an administrator opened
// without any.
//
// recordingPath is where the broker records the session, empty when nothing
// records it. It is written with the row, so everything the launch tells --
// the sponsor's notification, the pam.session.started event -- reads a
// session that already says whether it is recorded.
func (s *Service) recordPamLaunch(c *gin.Context, orgID string, entry *pamLaunchEntry, protocol, guacConnID string, injected bool, guacUsername, recordingPath string) string {
	ctx := c.Request.Context()
	userID := c.GetString("user_id")

	var sessionID string
	if err := s.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, guac_connection_id, credential_injected, guac_username, admin_bypass, recording_path, moderation_id, id, broker)
		VALUES ($1, $2, NULLIF($3,'')::uuid, NULLIF($4,''), NULLIF($5,''), $6, NULLIF($7,''), $8, NULLIF($9,''), NULLIF($10,'')::uuid,
		        COALESCE(NULLIF($11,'')::uuid, gen_random_uuid()), NULLIF($12,''))
		RETURNING id`,
		orgID, entry.ID, userID, protocol, guacConnID, injected, guacUsername, adminBypassed(entry.AdminBypass), recordingPath,
		entry.ModerationID, entry.SessionID, pamSessionBroker(entry.ReachMode, guacConnID)).Scan(&sessionID); err != nil {
		s.logger.Warn("recordPamLaunch: session ledger insert failed",
			zap.String("entry_id", entry.ID), zap.Error(err))
	}

	if _, err := s.db.Pool.Exec(ctx, `
		UPDATE pam_entries SET last_connected_at = NOW(), connect_count = connect_count + 1
		 WHERE id = $1 AND org_id = $2`, entry.ID, orgID); err != nil {
		s.logger.Warn("recordPamLaunch: counter update failed", zap.Error(err))
	}

	s.logAuditEvent(c, "pam.entry_connected", entry.ID, "pam_entry", map[string]interface{}{
		"entry_id":            entry.ID,
		"entry_name":          entry.Name,
		"entry_type":          entry.EntryType,
		"protocol":            protocol,
		"user_id":             userID,
		"credential_injected": injected,
		"recorded":            entry.RecordSession,
		"admin_bypass":        len(entry.AdminBypass) > 0,
		"admin_bypassed":      adminBypassed(entry.AdminBypass),
	})
	// An external user's sponsor is told the session started (I6).
	if entry.External && sessionID != "" {
		s.notifySponsorOfSession(ctx, orgID, userID, entry, sessionID)
	}
	if sessionID != "" {
		s.pamSessionStarted(orgID, sessionID, userID, entry, protocol, recordingPath != "")
	}
	return sessionID
}

// pamSessionBroker is the broker a session's connection id belongs to, empty
// for a session with no brokered connection.
func pamSessionBroker(reachMode, connID string) string {
	switch {
	case connID == "":
		return ""
	case reachMode == "ziti":
		return "ziti"
	}
	return "direct"
}

// adminBypassed renders the bypassed gates for the audit event: always a
// list, so a filter on the field never has to tell null from empty.
func adminBypassed(gates []string) []string {
	if gates == nil {
		return []string{}
	}
	return gates
}

// ---- Approval lifecycle (pre-connect gate) ----

// checkAndConsumePamApproval atomically consumes the most recent approved,
// unexpired pam_entry_access_requests row for (entry, user), and returns its
// id, "" when there is none. Same single-use
// pattern as the M3 guacamole gate. RLS scopes the statement via the request
// context's app.org_id.
func (s *Service) checkAndConsumePamApproval(ctx context.Context, entryID, userID string) (string, error) {
	var id string
	err := s.db.Pool.QueryRow(ctx,
		//orgscope:ignore RLS on pam_entry_access_requests is enforced via the request context's app.org_id setting
		`UPDATE pam_entry_access_requests SET status = 'consumed'
		  WHERE id = (
		        SELECT id FROM pam_entry_access_requests
		         WHERE entry_id      = $1
		           AND requester_id  = $2
		           AND status        = 'approved'
		           AND (expires_at IS NULL OR expires_at > NOW())
		         ORDER BY created_at DESC
		         LIMIT 1
		  )
		    AND status = 'approved'
		  RETURNING id`,
		entryID, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// releasePamApproval gives back an approval spent on a launch that failed
// before a session existed. "" gives back nothing.
func (s *Service) releasePamApproval(ctx context.Context, orgID, requestID string) {
	if requestID == "" {
		return
	}
	ctx = orgctx.With(context.WithoutCancel(ctx), orgctx.Org{ID: orgID})
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE pam_entry_access_requests SET status = 'approved'
		  WHERE id = $1 AND org_id = $2 AND status = 'consumed'`, requestID, orgID); err != nil {
		s.logger.Warn("a launch approval could not be given back",
			zap.String("request_id", requestID), zap.Error(err))
	}
}

// handlePamRequestAccess — POST /pam/entries/:id/request {reason}.
// The requester must hold the connect grant (or be admin — pointless but
// harmless); the approval is an additional, single-use gate on top.
//
// A request that came from an assistant card names it (X-Assist-Intent), as
// on the connect endpoint; a filed request spends the card.
func (s *Service) handlePamRequestAccess(c *gin.Context) {
	entryID := c.Param("id")
	var orgID, intent string
	if org, err := orgctx.From(c.Request.Context()); err == nil {
		var ok bool
		orgID = org.ID
		if intent, ok = s.checkIntent(c, orgID, c.GetString("user_id"), intentRequestAccess, "pam:"+entryID); !ok {
			return
		}
	}
	s.createPamAccessRequest(c, entryID)
	if intent != "" && c.Writer.Status() == http.StatusCreated {
		s.markIntentUsed(c, orgID, intent)
	}
}

// createPamAccessRequest files a pending pam_entry_access_requests row for the
// caller on entryID and answers 201 {request_id}. Shared by the entry route
// and the route-based Guacamole request, which resolves its entry first.
func (s *Service) createPamAccessRequest(c *gin.Context, entryID string) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body) // reason is optional

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	if !s.pamCallerIsAdmin(c) {
		allowed, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, userID, pamCallerRoles(c), "connect")
		if aclErr != nil || !allowed {
			c.JSON(http.StatusForbidden, gin.H{"error": "not permitted"})
			return
		}
	}

	// The window comes from the organization's policy (60 minutes unless set).
	expiresAt := time.Now().Add(s.pamPolicyFor(c.Request.Context(), getOrgID(c)).LaunchApprovalWindow())
	var requestID string
	err = s.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, reason, status, expires_at)
		SELECT $1, id, $3::uuid, NULLIF($4,''), 'pending', $5 FROM pam_entries WHERE id = $2 AND org_id = $1
		RETURNING id`,
		org.ID, entryID, userID, body.Reason, expiresAt).Scan(&requestID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("createPamAccessRequest: insert failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create access request"})
		return
	}

	s.logAuditEvent(c, "pam.access_requested", requestID, "pam_entry_access_request",
		map[string]interface{}{
			"entry_id": entryID, "requester_id": userID,
			"expires_at": expiresAt.Format(time.RFC3339),
		})
	s.notifySponsorOfLaunchRequest(ctx, org.ID, userID, entryID, requestID, body.Reason)
	c.JSON(http.StatusCreated, gin.H{"request_id": requestID})
}

// handlePamApproveRequest — POST /pam/entry-requests/:id/approve (admin).
func (s *Service) handlePamApproveRequest(c *gin.Context) {
	s.decidePamRequest(c, "approved", "pam.access_approved")
}

// handlePamDenyRequest — POST /pam/entry-requests/:id/deny (admin).
func (s *Service) handlePamDenyRequest(c *gin.Context) {
	s.decidePamRequest(c, "denied", "pam.access_denied")
}

func (s *Service) decidePamRequest(c *gin.Context, newStatus, auditAction string) {
	s.decidePamRequestAs(c, newStatus, auditAction, false)
}

// decidePamRequestAs decides a pending launch request. asSponsor is the
// sponsor's route: the request must be one of the caller's own external
// users', whichever the decision.
//
// An external (vendor) user's launch is approved by their sponsor (section
// 5.6 of the third-party access framework), on either route: an
// administrator who is not the sponsor can deny it but not approve it. The
// rule is in the statement, so it is atomic with the status check.
func (s *Service) decidePamRequestAs(c *gin.Context, newStatus, auditAction string, asSponsor bool) {
	requestID := c.Param("id")
	approverID := c.GetString("user_id")

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Four-eyes: an admin who filed a PAM access request must not approve their
	// OWN request. Deny is allowed (a requester can effectively withdraw), but
	// approval requires a different person. Enforced in SQL via requester_id
	// <> approver so it is atomic with the status check.
	guard := ""
	if newStatus == "approved" {
		// A launch request lives for the organization's approval window (60
		// minutes unless set), and an approval past that is one
		// checkAndConsumePamApproval never honours: refused here, not recorded
		// as an approval nobody can use.
		guard = ` AND r.requester_id <> NULLIF($2,'')::uuid
		  AND (r.expires_at IS NULL OR r.expires_at > NOW())
		  AND NOT EXISTS (SELECT 1 FROM users u
		                   WHERE u.id = r.requester_id AND u.org_id = r.org_id AND u.user_type = 'external'
		                     AND u.sponsor_user_id IS DISTINCT FROM NULLIF($2,'')::uuid)`
	}
	if asSponsor {
		guard += ` AND EXISTS (SELECT 1 FROM users u
		                        WHERE u.id = r.requester_id AND u.org_id = r.org_id AND u.user_type = 'external'
		                          AND u.sponsor_user_id = NULLIF($2,'')::uuid)`
	}

	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE pam_entry_access_requests r
		    SET status = $1, approver_id = NULLIF($2,'')::uuid, decided_at = NOW()
		  WHERE r.id = $3 AND r.org_id = $4 AND r.status = 'pending'`+guard,
		newStatus, approverID, requestID, org.ID)
	if err != nil {
		s.logger.Error("decidePamRequest: update failed",
			zap.String("request_id", logsafe.Clean(requestID)), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update request"})
		return
	}
	if tag.RowsAffected() == 0 {
		// Say why, for a request that is there and pending; anything else, and
		// on the sponsor's route a request that is not one of the caller's
		// external users', is not found.
		var requesterID, requesterType, sponsorID string
		var expired bool
		_ = s.db.Pool.QueryRow(ctx,
			`SELECT r.requester_id::text, COALESCE(u.user_type, ''), COALESCE(u.sponsor_user_id::text, ''),
			        COALESCE(r.expires_at <= NOW(), false)
			   FROM pam_entry_access_requests r
			   LEFT JOIN users u ON u.id = r.requester_id AND u.org_id = r.org_id
			  WHERE r.id = $1 AND r.org_id = $2 AND r.status = 'pending'`,
			requestID, org.ID).Scan(&requesterID, &requesterType, &sponsorID, &expired)
		external := requesterType == externalid.TypeExternal
		switch {
		case requesterID == "", asSponsor && (!external || sponsorID != approverID):
			c.JSON(http.StatusNotFound, gin.H{"error": "request not found or not pending"})
		case newStatus == "approved" && expired:
			c.JSON(http.StatusConflict, gin.H{
				"error": "this launch request has expired; the requester can file a new one",
				"code":  "launch_request_expired",
			})
		case newStatus == "approved" && requesterID == approverID:
			c.JSON(http.StatusForbidden, gin.H{"error": "you cannot approve your own access request (four-eyes)"})
		case newStatus == "approved" && external && sponsorID != approverID:
			c.JSON(http.StatusForbidden, gin.H{
				"error": "an external user's launch is approved by their sponsor",
				"code":  "external_launch_needs_sponsor",
			})
		default:
			c.JSON(http.StatusNotFound, gin.H{"error": "request not found or not pending"})
		}
		return
	}

	as := "administrator"
	if asSponsor {
		as = "sponsor"
	}
	s.logAuditEvent(c, auditAction, requestID, "pam_entry_access_request",
		map[string]interface{}{"request_id": requestID, "approver_id": approverID, "new_status": newStatus, "as": as})
	s.notifyPamLaunchDecision(ctx, org.ID, requestID, newStatus)
	c.JSON(http.StatusOK, gin.H{"request_id": requestID, "status": newStatus})
}

// handlePamSponsorApproveRequest — POST /pam/sponsored/entry-requests/:id/approve.
// The sponsor of an external user approves one of their launch requests.
func (s *Service) handlePamSponsorApproveRequest(c *gin.Context) {
	s.decidePamRequestAs(c, "approved", "pam.access_approved", true)
}

// handlePamSponsorDenyRequest — POST /pam/sponsored/entry-requests/:id/deny.
func (s *Service) handlePamSponsorDenyRequest(c *gin.Context) {
	s.decidePamRequestAs(c, "denied", "pam.access_denied", true)
}

// handlePamListSponsoredRequests — GET /pam/sponsored/entry-requests: the
// pending, unexpired launch requests of the external users the caller
// sponsors. Empty for anyone who sponsors no one.
func (s *Service) handlePamListSponsoredRequests(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id, r.entry_id, e.name, e.entry_type, r.requester_id::text,
		       r.reason, r.status, r.approver_id::text, r.decided_at, r.expires_at, r.created_at,
		       COALESCE(NULLIF(u.email, ''), u.username, ''), u.user_type = 'external'
		  FROM pam_entry_access_requests r
		  JOIN pam_entries e ON e.id = r.entry_id AND e.org_id = r.org_id
		  JOIN users u ON u.id = r.requester_id AND u.org_id = r.org_id
		 WHERE r.org_id = $1 AND r.status = 'pending' AND r.expires_at > NOW()
		   AND u.user_type = 'external' AND u.sponsor_user_id = NULLIF($2,'')::uuid
		 ORDER BY r.created_at DESC`, org.ID, c.GetString("user_id"))
	if err != nil {
		s.logger.Error("handlePamListSponsoredRequests: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list requests"})
		return
	}
	defer rows.Close()
	c.JSON(http.StatusOK, gin.H{"requests": scanPamAccessRequests(rows, s.logger)})
}

// PamAccessRequest is the API row for the approval queues.
type PamAccessRequest struct {
	ID          string `json:"id"`
	EntryID     string `json:"entry_id"`
	EntryName   string `json:"entry_name"`
	EntryType   string `json:"entry_type"`
	RequesterID string `json:"requester_id"`
	// Requester names who asked, for a queue a person reads, and External
	// says the requester is an external user, whose launch only their
	// sponsor approves.
	Requester  string     `json:"requester"`
	External   bool       `json:"external"`
	Reason     string     `json:"reason,omitempty"`
	Status     string     `json:"status"`
	ApproverID *string    `json:"approver_id,omitempty"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

func scanPamAccessRequests(rows pgx.Rows, logger *zap.Logger) []PamAccessRequest {
	requests := []PamAccessRequest{}
	for rows.Next() {
		var r PamAccessRequest
		var reason *string
		if err := rows.Scan(&r.ID, &r.EntryID, &r.EntryName, &r.EntryType, &r.RequesterID,
			&reason, &r.Status, &r.ApproverID, &r.DecidedAt, &r.ExpiresAt, &r.CreatedAt,
			&r.Requester, &r.External); err != nil {
			logger.Warn("scanPamAccessRequests: scan failed", zap.Error(err))
			continue
		}
		if reason != nil {
			r.Reason = *reason
		}
		requests = append(requests, r)
	}
	return requests
}

// handlePamListRequests — GET /pam/entry-requests (admin): the pending queue,
// without the requests whose hour has passed (they can no longer be approved).
func (s *Service) handlePamListRequests(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id, r.entry_id, e.name, e.entry_type, r.requester_id::text,
		       r.reason, r.status, r.approver_id::text, r.decided_at, r.expires_at, r.created_at,
		       COALESCE(NULLIF(u.email, ''), u.username, ''), COALESCE(u.user_type, '') = 'external'
		  FROM pam_entry_access_requests r
		  JOIN pam_entries e ON e.id = r.entry_id
		  LEFT JOIN users u ON u.id = r.requester_id AND u.org_id = r.org_id
		 WHERE r.org_id = $1 AND r.status = 'pending' AND (r.expires_at IS NULL OR r.expires_at > NOW())
		 ORDER BY r.created_at DESC`, org.ID)
	if err != nil {
		s.logger.Error("handlePamListRequests: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list requests"})
		return
	}
	defer rows.Close()
	c.JSON(http.StatusOK, gin.H{"requests": scanPamAccessRequests(rows, s.logger)})
}

// handlePamListMyRequests — GET /pam/my-entry-requests: the caller's own
// requests, newest first, all statuses.
func (s *Service) handlePamListMyRequests(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id, r.entry_id, e.name, e.entry_type, r.requester_id::text,
		       r.reason, r.status, r.approver_id::text, r.decided_at, r.expires_at, r.created_at,
		       COALESCE(NULLIF(u.email, ''), u.username, ''), COALESCE(u.user_type, '') = 'external'
		  FROM pam_entry_access_requests r
		  JOIN pam_entries e ON e.id = r.entry_id
		  LEFT JOIN users u ON u.id = r.requester_id AND u.org_id = r.org_id
		 WHERE r.org_id = $1 AND r.requester_id::text = $2
		 ORDER BY r.created_at DESC
		 LIMIT 100`, org.ID, userID)
	if err != nil {
		s.logger.Error("handlePamListMyRequests: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list requests"})
		return
	}
	defer rows.Close()
	c.JSON(http.StatusOK, gin.H{"requests": scanPamAccessRequests(rows, s.logger)})
}

// ---- Session ledger ----

// PamEntrySession is the API row for the launch ledger.
type PamEntrySession struct {
	ID                 string     `json:"id"`
	EntryID            string     `json:"entry_id"`
	EntryName          string     `json:"entry_name"`
	UserID             *string    `json:"user_id,omitempty"`
	Protocol           *string    `json:"protocol,omitempty"`
	CredentialInjected bool       `json:"credential_injected"`
	RecordingAvailable bool       `json:"recording_available"`
	StartedAt          time.Time  `json:"started_at"`
	EndedAt            *time.Time `json:"ended_at,omitempty"`
	Status             string     `json:"status"`
}

// handlePamListSessions — GET /pam/sessions (admin): recent launches.
func (s *Service) handlePamListSessions(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT s.id, s.entry_id, e.name, s.user_id::text, s.protocol,
		       s.credential_injected, (COALESCE(s.recording_path,'') <> '' AND s.recording_purged_at IS NULL),
		       s.started_at, s.ended_at, s.status
		  FROM pam_entry_sessions s
		  JOIN pam_entries e ON e.id = s.entry_id
		 WHERE s.org_id = $1
		 ORDER BY s.started_at DESC
		 LIMIT 200`, org.ID)
	if err != nil {
		s.logger.Error("handlePamListSessions: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list sessions"})
		return
	}
	defer rows.Close()

	sessions := []PamEntrySession{}
	for rows.Next() {
		var r PamEntrySession
		if err := rows.Scan(&r.ID, &r.EntryID, &r.EntryName, &r.UserID, &r.Protocol,
			&r.CredentialInjected, &r.RecordingAvailable, &r.StartedAt, &r.EndedAt, &r.Status); err != nil {
			s.logger.Warn("handlePamListSessions: scan failed", zap.Error(err))
			continue
		}
		sessions = append(sessions, r)
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

// errPamSessionShared is a session on a broker connection that someone else has
// an active session on too, under the shared broker account: cutting one cuts
// both, and ending the row alone would leave its URL open under the other's.
var errPamSessionShared = errors.New("the session shares its broker connection with another user's; an administrator can end it")

// errPamSessionNotCut is a session the broker did not confirm as ended.
var errPamSessionNotCut = errors.New("the session broker still serves the session; try again")

// endPamSessionOnRequest ends one active session someone asked to end: cut on
// its broker first, and marked ended only then (endPamEntrySessionRows).
// Without admin it ends the user's own session only, and none that could not be
// cut alone. An administrator also ends one whose broker is not configured.
// pgx.ErrNoRows means there is no such session for the caller.
func (s *Service) endPamSessionOnRequest(ctx context.Context, orgID, userID, sessionID string, admin bool) error {
	if _, err := uuid.Parse(sessionID); err != nil {
		return pgx.ErrNoRows
	}
	var row pamSessionRow
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT s.id, COALESCE(s.guac_connection_id, ''), COALESCE(s.guac_username, ''), COALESCE(s.broker, e.reach_mode, '')
		  FROM pam_entry_sessions s
		  JOIN pam_entries e ON e.id = s.entry_id AND e.org_id = s.org_id
		 WHERE s.id = $1 AND s.org_id = $2 AND s.status = 'active' AND ($3 OR s.user_id::text = $4)`,
		sessionID, orgID, admin, userID).Scan(&row.rowID, &row.connID, &row.guacUser, &row.reach); err != nil {
		return err
	}
	if !admin && row.connID != "" && row.guacUser == "" {
		var shared bool
		if err := s.db.Pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pam_entry_sessions o
				  JOIN pam_entries e ON e.id = o.entry_id AND e.org_id = o.org_id
				 WHERE o.org_id = $1 AND o.status = 'active' AND o.guac_connection_id = $2
				   AND COALESCE(o.guac_username, '') = ''
				   AND o.user_id::text IS DISTINCT FROM $3
				   AND (COALESCE(o.broker, e.reach_mode, '') = 'ziti') = $4)`,
			orgID, row.connID, userID, row.reach == "ziti").Scan(&shared); err != nil {
			return err
		}
		if shared {
			return errPamSessionShared
		}
	}
	if admin && row.connID != "" && s.brokerFor(row.reach) == nil {
		if !s.endPamRowWithoutCut(ctx, orgID, row.rowID, sessionEndNoBroker, userID) {
			return errPamSessionNotCut
		}
		return nil
	}
	warn := func(step string, err error) {
		s.logger.Warn("ending a PAM session", zap.String("step", step),
			zap.String("session_id", logsafe.Clean(sessionID)), zap.Error(err))
	}
	if len(s.endPamEntrySessionRows(ctx, orgID, []pamSessionRow{row}, warn)) == 0 {
		return errPamSessionNotCut
	}
	s.pamSessionEnded(orgID, row.rowID, sessionEndRequested, userID)
	return nil
}

// handlePamEndSession — POST /pam/sessions/:id/end. The launcher (or an
// admin) ends a live session: the broker connection is cut, then the ledger
// row is marked ended.
func (s *Service) handlePamEndSession(c *gin.Context) {
	sessionID := c.Param("id")
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	err = s.endPamSessionOnRequest(ctx, org.ID, c.GetString("user_id"), sessionID, s.pamCallerIsAdmin(c))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "active session not found"})
	case errors.Is(err, errPamSessionShared):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "code": "session_shared"})
	case errors.Is(err, errPamSessionNotCut):
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "code": "session_not_ended"})
	case err != nil:
		s.logger.Error("handlePamEndSession: failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to end session"})
	default:
		c.JSON(http.StatusOK, gin.H{"id": sessionID, "status": "ended"})
	}
}
