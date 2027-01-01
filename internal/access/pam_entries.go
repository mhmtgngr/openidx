// Package access — PAM connection manager (Devolutions RDM parity).
//
// The RDM-style entry tree over the M1–M5 PAM foundations: org-scoped folders
// and typed entries (remote sessions, credentials, secure information records)
// whose secret payloads are envelope-encrypted vault_secrets rows. Entries are
// permissioned per principal (view/connect/edit/reveal), can link a shared
// credential entry (RDM "linked credential"), and launch through the Guacamole
// broker with the credential injected server-side (pam_launch.go) — the user
// opens a remote session without ever seeing the password.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/pamgrant"
	"github.com/openidx/openidx/internal/vault"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// ---- Entry-type catalog (RDM parity) ----

// PamEntryType describes one supported entry type. Kind partitions the
// catalog the way RDM does: "session" entries are launchable connections,
// "credential" entries hold reusable secrets other entries link to, and
// "info" entries are secure information records (notes, cards, licenses…).
type PamEntryType struct {
	Type        string `json:"type"`
	Kind        string `json:"kind"` // session | credential | info
	Label       string `json:"label"`
	Protocol    string `json:"protocol,omitempty"` // guacamole protocol for brokered session types
	SecretLabel string `json:"secret_label,omitempty"`
}

// pamEntryTypeCatalog enumerates every supported entry type. Order is the
// display order the console uses.
var pamEntryTypeCatalog = []PamEntryType{
	// Remote sessions — brokered through Guacamole with server-side credential injection.
	{Type: "rdp", Kind: "session", Label: "RDP Session", Protocol: "rdp", SecretLabel: "Password"},
	// A Windows RemoteApp host — a plain RDP target that publishes single apps
	// (see internal/access/windows_apps.go). Same brokered launch as rdp; the
	// separate type lets the app catalog and pools reference "hosts" cleanly.
	{Type: "windows_app_host", Kind: "session", Label: "Windows App Host", Protocol: "rdp", SecretLabel: "Password"},
	{Type: "ssh", Kind: "session", Label: "SSH Shell", Protocol: "ssh", SecretLabel: "Password or private key"},
	{Type: "vnc", Kind: "session", Label: "VNC Session", Protocol: "vnc", SecretLabel: "Password"},
	{Type: "telnet", Kind: "session", Label: "Telnet Session", Protocol: "telnet", SecretLabel: "Password"},
	// Website sessions launch by URL (no Guacamole brokering).
	{Type: "website", Kind: "session", Label: "Website", SecretLabel: "Password"},
	// Reusable credentials (RDM "Credential" entries; linkable from sessions).
	{Type: "credential", Kind: "credential", Label: "Credential (username/password)", SecretLabel: "Password"},
	{Type: "ssh_key", Kind: "credential", Label: "SSH Private Key", SecretLabel: "Private key"},
	{Type: "api_key", Kind: "credential", Label: "API Key", SecretLabel: "API key"},
	{Type: "certificate", Kind: "credential", Label: "Certificate", SecretLabel: "Certificate (PEM)"},
	// Secure information records (RDM "Information" entries).
	{Type: "secure_note", Kind: "info", Label: "Secure Note", SecretLabel: "Note body"},
	{Type: "website_login", Kind: "info", Label: "Website Login", SecretLabel: "Password"},
	{Type: "bank_account", Kind: "info", Label: "Bank Account", SecretLabel: "Account details"},
	{Type: "credit_card", Kind: "info", Label: "Credit Card", SecretLabel: "Card details"},
	{Type: "software_license", Kind: "info", Label: "Software License", SecretLabel: "License key"},
	{Type: "serial_number", Kind: "info", Label: "Serial Number", SecretLabel: "Serial"},
	{Type: "email_account", Kind: "info", Label: "Email Account", SecretLabel: "Password"},
	{Type: "alarm_code", Kind: "info", Label: "Alarm Code", SecretLabel: "Code"},
	{Type: "passport", Kind: "info", Label: "Passport", SecretLabel: "Passport details"},
	{Type: "drivers_license", Kind: "info", Label: "Driver's License", SecretLabel: "License details"},
	{Type: "wifi", Kind: "info", Label: "Wi-Fi", SecretLabel: "Wi-Fi password"},
	{Type: "phone", Kind: "info", Label: "Phone / Voicemail", SecretLabel: "PIN"},
	{Type: "document", Kind: "info", Label: "Document", SecretLabel: "Content"},
}

// pamEntryTypeByName indexes the catalog by type name.
var pamEntryTypeByName = func() map[string]PamEntryType {
	m := make(map[string]PamEntryType, len(pamEntryTypeCatalog))
	for _, t := range pamEntryTypeCatalog {
		m[t.Type] = t
	}
	return m
}()

// pamVaultSecretType maps an entry type to the vault_secrets.type its secret
// payload is stored under. The launch path keys the injection parameter off
// this ("ssh_key" → private-key, everything else → password), matching the M3
// convention in buildInjectedParams.
func pamVaultSecretType(entryType string) string {
	switch entryType {
	case "ssh_key":
		return "ssh_key"
	case "api_key":
		return "api_key"
	case "certificate":
		return "certificate"
	case "rdp", "windows_app_host", "ssh", "vnc", "telnet", "website", "credential", "website_login", "email_account", "wifi":
		return "password"
	default:
		return "pam_data"
	}
}

// pamGrantActions is the closed set of per-entry ACL actions.
var pamGrantActions = map[string]bool{"view": true, "connect": true, "edit": true, "reveal": true}

// ---- Auth helpers ----

// pamCallerIsAdmin mirrors requireAdminRole's posture for inline checks: a
// caller is admin when the request carries an admin / super_admin role.
//
// The local-development convenience bypass (treat every caller as admin so a
// single unauthenticated dev caller isn't hidden from all entries) is now an
// EXPLICIT opt-in via DevAdminBypass — it is NOT implied by APP_ENV=development.
// Piggybacking the bypass on IsDevelopment() meant a box left in dev mode
// exposed the whole PAM inventory to anonymous callers; gating it behind a
// dedicated flag keeps the endpoint controlled by default even in dev.
func (s *Service) pamCallerIsAdmin(c *gin.Context) bool {
	if s.config != nil && s.config.DevAdminBypass {
		return true
	}
	if rolesRaw, ok := c.Get("roles"); ok {
		if roles, ok := rolesRaw.([]string); ok {
			for _, r := range roles {
				if r == "admin" || r == "super_admin" {
					return true
				}
			}
		}
	}
	return false
}

// pamCallerRoles returns the authenticated caller's roles ([] when unauthenticated).
func pamCallerRoles(c *gin.Context) []string {
	if rolesRaw, ok := c.Get("roles"); ok {
		if roles, ok := rolesRaw.([]string); ok {
			return roles
		}
	}
	return nil
}

// pamEntryAllowed reports whether userID holds a non-expired grant carrying
// action on the entry (directly or via one of their roles). Admins are
// checked at the call sites and bypass this.
func (s *Service) pamEntryAllowed(ctx context.Context, orgID, entryID, userID string, roles []string, action string) (bool, error) {
	// The predicate lives in internal/pamgrant, where governance asks it too
	// before taking a request for an entry: one statement of who holds what.
	return pamgrant.Holds(ctx, s.db.Pool, orgID, entryID, userID, roles, action)
}

// pamGrantVisibleSQL is the " AND EXISTS (...)" clause that keeps pam_entries
// e to the entries the user (parameter $userIdx) holds an unexpired grant on,
// directly, through a role ($rolesIdx) or through a group ($groupsIdx). The
// entry list, My Network and the connect assistant's map all ask it, so none of
// them can show more than the others.
func pamGrantVisibleSQL(userIdx, rolesIdx, groupsIdx int) string {
	return `
		   AND ` + pamGrantHeldSQL("", userIdx, rolesIdx, groupsIdx)
}

// pamGrantHeldSQL is the EXISTS over the caller's live grants on entry e that
// allow action, or any action when it is empty. action is a constant of this
// package, never input.
func pamGrantHeldSQL(action string, userIdx, rolesIdx, groupsIdx int) string {
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM pam_entry_grants g
		                WHERE g.entry_id = e.id
		                  AND ('%[4]s' = '' OR '%[4]s' = ANY(g.actions))
		                  AND (g.expires_at IS NULL OR g.expires_at > NOW())
		                  AND ((g.principal_type = 'user' AND g.principal_id = $%[1]d)
		                    OR (g.principal_type = 'role' AND g.principal_id = ANY($%[2]d))
		                    OR (g.principal_type = 'group' AND g.principal_id = ANY($%[3]d))))`, userIdx, rolesIdx, groupsIdx, action)
}

// userGroupIDs returns the group IDs (as strings) the user belongs to in the
// org, so group-principal grants expand alongside user/role grants.
// group_memberships.group_id is UUID; cast to text since pam_entry_grants /
// group_application_assignments compare principal ids as text.
func (s *Service) userGroupIDs(ctx context.Context, orgID, userID string) ([]string, error) {
	if userID == "" || orgID == "" {
		return nil, nil
	}
	rows, err := s.db.Pool.Query(ctx,
		`SELECT group_id::text FROM group_memberships WHERE user_id = $1 AND org_id = $2
		    AND (expires_at IS NULL OR expires_at > NOW())`,
		userID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ---- DTOs ----

// PamFolder is a folder-tree node (RDM "group").
type PamFolder struct {
	ID          string    `json:"id"`
	ParentID    string    `json:"parent_id,omitempty"`
	Name        string    `json:"name"`
	Icon        string    `json:"icon,omitempty"`
	Description string    `json:"description,omitempty"`
	EntryCount  int       `json:"entry_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// PamEntry is the API representation of a pam_entries row. It deliberately
// carries no secret material — HasSecret/CredentialEntryID say where the
// secret lives, never what it is.
type PamEntry struct {
	ID          string                 `json:"id"`
	FolderID    string                 `json:"folder_id,omitempty"`
	Name        string                 `json:"name"`
	EntryType   string                 `json:"entry_type"`
	Kind        string                 `json:"kind"`
	Description string                 `json:"description,omitempty"`
	Tags        []string               `json:"tags"`
	Hostname    string                 `json:"hostname,omitempty"`
	Port        int                    `json:"port,omitempty"`
	Username    string                 `json:"username,omitempty"`
	Domain      string                 `json:"domain,omitempty"`
	URL         string                 `json:"url,omitempty"`
	Settings    map[string]interface{} `json:"settings"`
	HasSecret   bool                   `json:"has_secret"`
	// VaultSecretID names the vault secret injected into sessions (no material),
	// so the console can show and enable its rotation policy.
	VaultSecretID       string `json:"vault_secret_id,omitempty"`
	CredentialEntryID   string `json:"credential_entry_id,omitempty"`
	CredentialEntryName string `json:"credential_entry_name,omitempty"`
	AllowReveal         bool   `json:"allow_reveal"`
	RequireApproval     bool   `json:"require_approval"`
	// RequireModerator: a session on the entry waits until a moderator
	// joins to watch it (moderated_sessions.go).
	RequireModerator    bool   `json:"require_moderator"`
	DualControlRequired bool   `json:"dual_control_required"`
	ExclusiveCheckout   bool   `json:"exclusive_checkout"`
	BreakGlassEnabled   bool   `json:"break_glass_enabled"`
	RecordSession       bool   `json:"record_session"`
	ReachMode           string `json:"reach_mode"`
	Renderer            string `json:"renderer"`
	ZitiEnabled         bool   `json:"ziti_enabled"`
	Favorite            bool   `json:"favorite"`
	// How an RDP session checks the target's certificate, and what crosses
	// a session besides the screen (migration 239).
	RDPCertMode         string   `json:"rdp_cert_mode"`
	RDPCertFingerprints []string `json:"rdp_cert_fingerprints"`
	AllowCopy           bool     `json:"allow_copy"`
	AllowPaste          bool     `json:"allow_paste"`
	AllowFileTransfer   bool     `json:"allow_file_transfer"`
	// Actions are the grant actions the caller holds on the entry, set by
	// the entry list so the console offers only what the API will allow.
	// An administrator, whom the grant checks do not apply to, holds every
	// action.
	Actions         []string   `json:"actions,omitempty"`
	LastConnectedAt *time.Time `json:"last_connected_at,omitempty"`
	ConnectCount    int        `json:"connect_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// pamEntryUpsertReq is the create/update request body. Secret is write-only:
// on create it seeds vault version 1; on update it appends a new version.
type pamEntryUpsertReq struct {
	FolderID          string                 `json:"folder_id"`
	Name              string                 `json:"name"`
	EntryType         string                 `json:"entry_type"`
	Description       string                 `json:"description"`
	Tags              []string               `json:"tags"`
	Hostname          string                 `json:"hostname"`
	Port              int                    `json:"port"`
	Username          string                 `json:"username"`
	Domain            string                 `json:"domain"`
	URL               string                 `json:"url"`
	Settings          map[string]interface{} `json:"settings"`
	Secret            string                 `json:"secret"`
	CredentialEntryID string                 `json:"credential_entry_id"`
	AllowReveal       bool                   `json:"allow_reveal"`
	RequireApproval   bool                   `json:"require_approval"`
	// RequireModerator is a pointer so an update that leaves it out keeps it:
	// the console's entry form predates the field, and saving it must not
	// clear a moderation requirement it never showed.
	RequireModerator *bool `json:"require_moderator"`
	// DualControlRequired, ExclusiveCheckout, BreakGlassEnabled are the v105
	// checkout controls; all default false so existing entries are unaffected.
	DualControlRequired bool   `json:"dual_control_required"`
	ExclusiveCheckout   bool   `json:"exclusive_checkout"`
	BreakGlassEnabled   bool   `json:"break_glass_enabled"`
	RecordSession       bool   `json:"record_session"`
	Renderer            string `json:"renderer"`
	// The session policy (migration 239). Pointers, so an update that leaves
	// one out keeps what the entry has: a client that predates the fields
	// must not reset a pinned certificate or open the file channel by saving.
	RDPCertMode         *string   `json:"rdp_cert_mode"`
	RDPCertFingerprints *[]string `json:"rdp_cert_fingerprints"`
	AllowCopy           *bool     `json:"allow_copy"`
	AllowPaste          *bool     `json:"allow_paste"`
	AllowFileTransfer   *bool     `json:"allow_file_transfer"`
}

// pamMaxCertFingerprints bounds the pinned certificates on one entry: enough
// for a rotation (old and new) on every host behind one name.
const pamMaxCertFingerprints = 8

// resolvePamSessionPolicy merges the request's session policy over cur (the
// entry's stored policy on update, the defaults on create) and validates it.
// An RDP mode is meaningful only for an RDP-protocol entry; any other entry
// keeps 'verify' and no fingerprints, whatever was asked.
func resolvePamSessionPolicy(req *pamEntryUpsertReq, protocol string, cur pamSessionPolicy) (pamSessionPolicy, error) {
	pol := cur
	if req.AllowCopy != nil {
		pol.AllowCopy = *req.AllowCopy
	}
	if req.AllowPaste != nil {
		pol.AllowPaste = *req.AllowPaste
	}
	if req.AllowFileTransfer != nil {
		pol.AllowFileTransfer = *req.AllowFileTransfer
	}
	if protocol != "rdp" {
		if req.RDPCertMode != nil && *req.RDPCertMode != "" && *req.RDPCertMode != pamRDPCertVerify {
			return pol, errors.New("rdp_cert_mode applies to RDP entries only")
		}
		pol.RDPCertMode, pol.RDPCertFingerprints = pamRDPCertVerify, []string{}
		return pol, nil
	}
	if req.RDPCertMode != nil {
		switch *req.RDPCertMode {
		case pamRDPCertVerify, pamRDPCertPin, pamRDPCertIgnore:
			pol.RDPCertMode = *req.RDPCertMode
		default:
			return pol, fmt.Errorf("rdp_cert_mode must be verify, pin or ignore, not %q", *req.RDPCertMode)
		}
	}
	if req.RDPCertFingerprints != nil {
		if len(*req.RDPCertFingerprints) > pamMaxCertFingerprints {
			return pol, fmt.Errorf("at most %d certificate fingerprints may be pinned", pamMaxCertFingerprints)
		}
		fps := make([]string, 0, len(*req.RDPCertFingerprints))
		seen := map[string]bool{}
		for _, raw := range *req.RDPCertFingerprints {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			fp, ok := normalizePamCertFingerprint(raw)
			if !ok {
				return pol, errors.New("a certificate fingerprint is sha256:, sha384: or sha512: followed by the digest as colon-separated hex pairs")
			}
			if !seen[fp] {
				seen[fp] = true
				fps = append(fps, fp)
			}
		}
		pol.RDPCertFingerprints = fps
	}
	if pol.RDPCertFingerprints == nil {
		pol.RDPCertFingerprints = []string{}
	}
	if pol.RDPCertMode == pamRDPCertPin && len(pol.RDPCertFingerprints) == 0 {
		return pol, errors.New("pinning the certificate needs at least one fingerprint")
	}
	return pol, nil
}

// pamSessionPolicyLoosened reports whether next lets more through than cur:
// a weaker certificate check, or a channel opened. Changing an entry that way
// is an administrator's decision, not an editor's.
func pamSessionPolicyLoosened(cur, next pamSessionPolicy) bool {
	strength := map[string]int{pamRDPCertIgnore: 0, pamRDPCertVerify: 1, pamRDPCertPin: 1}
	if strength[next.RDPCertMode] < strength[cur.RDPCertMode] {
		return true
	}
	// A pinned fingerprint the entry did not trust before trusts a certificate
	// it would have refused, unless it accepted every certificate already.
	if next.RDPCertMode == pamRDPCertPin && cur.RDPCertMode != pamRDPCertIgnore {
		had := map[string]bool{}
		if cur.RDPCertMode == pamRDPCertPin {
			for _, fp := range cur.RDPCertFingerprints {
				had[fp] = true
			}
		}
		for _, fp := range next.RDPCertFingerprints {
			if !had[fp] {
				return true
			}
		}
	}
	return (next.AllowCopy && !cur.AllowCopy) || (next.AllowPaste && !cur.AllowPaste) ||
		(next.AllowFileTransfer && !cur.AllowFileTransfer)
}

// pamSessionPolicyChanges lists the policy fields that differ, old and new,
// for the pam.entry_policy_changed audit record. Fingerprints are public
// (they identify a certificate, they do not unlock anything).
func pamSessionPolicyChanges(cur, next pamSessionPolicy) map[string]interface{} {
	ch := map[string]interface{}{}
	if cur.RDPCertMode != next.RDPCertMode {
		ch["rdp_cert_mode"] = map[string]string{"from": cur.RDPCertMode, "to": next.RDPCertMode}
	}
	if !pamSameStrings(cur.RDPCertFingerprints, next.RDPCertFingerprints) {
		ch["rdp_cert_fingerprints"] = map[string][]string{"from": cur.RDPCertFingerprints, "to": next.RDPCertFingerprints}
	}
	for name, pair := range map[string][2]bool{
		"allow_copy":          {cur.AllowCopy, next.AllowCopy},
		"allow_paste":         {cur.AllowPaste, next.AllowPaste},
		"allow_file_transfer": {cur.AllowFileTransfer, next.AllowFileTransfer},
	} {
		if pair[0] != pair[1] {
			ch[name] = map[string]bool{"from": pair[0], "to": pair[1]}
		}
	}
	return ch
}

func pamSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// pamDefaultSessionPolicy is a new entry's policy: the certificate checked,
// the clipboard open both ways, no file transfer.
func pamDefaultSessionPolicy() pamSessionPolicy {
	return pamSessionPolicy{RDPCertMode: pamRDPCertVerify, RDPCertFingerprints: []string{},
		AllowCopy: true, AllowPaste: true}
}

// pamNormalizeRenderer clamps a requested renderer to a safe, valid value.
// Defaults to 'guacamole'. 'wasm-ssh' is only allowed for ssh-protocol entries
// (the in-browser terminal); 'novnc'/'support' pass through for future use.
// Anything unrecognized falls back to 'guacamole' so a bad client value can
// never brick a launch.
func pamNormalizeRenderer(renderer, entryType string) string {
	switch renderer {
	case "wasm-ssh":
		if pamEntryTypeByName[entryType].Protocol == "ssh" {
			return "wasm-ssh"
		}
		return "guacamole"
	case "novnc", "support":
		return renderer
	default:
		return "guacamole"
	}
}

// validatePamEntry checks the type against the catalog and the per-kind
// required fields. Returns the catalog record on success.
func validatePamEntry(req *pamEntryUpsertReq) (PamEntryType, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return PamEntryType{}, errors.New("name is required")
	}
	t, ok := pamEntryTypeByName[req.EntryType]
	if !ok {
		return PamEntryType{}, fmt.Errorf("unsupported entry_type %q", req.EntryType)
	}
	if t.Protocol != "" && strings.TrimSpace(req.Hostname) == "" {
		return PamEntryType{}, fmt.Errorf("hostname is required for %s entries", t.Type)
	}
	if t.Type == "website" && strings.TrimSpace(req.URL) == "" {
		return PamEntryType{}, errors.New("url is required for website entries")
	}
	if req.Port < 0 || req.Port > 65535 {
		return PamEntryType{}, errors.New("port out of range")
	}
	// A moderator watches a session, and an entry that opens none has nothing
	// to watch.
	if req.RequireModerator != nil && *req.RequireModerator && t.Protocol == "" {
		return PamEntryType{}, fmt.Errorf("a %s entry opens no session, so it cannot require a moderator", t.Type)
	}
	// The browser terminal records nothing and runs no session a moderator
	// can watch, so it refuses an entry that asks for either, and an entry
	// set to open there could never be opened.
	if pamNormalizeRenderer(req.Renderer, req.EntryType) == "wasm-ssh" {
		if req.RecordSession {
			return PamEntryType{}, errors.New("the browser terminal records nothing, so an entry whose sessions are recorded cannot open there: turn off one of the two")
		}
		if req.RequireModerator != nil && *req.RequireModerator {
			return PamEntryType{}, errors.New("the browser terminal runs no session a moderator can watch, so a moderated entry cannot open there: turn off one of the two")
		}
	}
	// RemoteApp command-line args must never carry a secret (visible in the
	// target's process list). Reject on write so the mistake surfaces in the
	// entry dialog, not as an opaque failure at launch.
	if raw, ok := req.Settings["remote-app-args"]; ok {
		if s, ok := raw.(string); ok {
			if err := validateRemoteAppArgs(s); err != nil {
				return PamEntryType{}, err
			}
		}
	}
	return t, nil
}

// pamDefaultPort fills the protocol default when the request leaves port 0.
func pamDefaultPort(entryType string, port int) int {
	if port != 0 {
		return port
	}
	switch entryType {
	case "rdp", "windows_app_host":
		return 3389
	case "ssh":
		return 22
	case "vnc":
		return 5900
	case "telnet":
		return 23
	}
	return 0
}

// ---- Folder handlers ----

// handlePamListFolders — GET /pam/folders (any authenticated user).
func (s *Service) handlePamListFolders(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT f.id, COALESCE(f.parent_id::text,''), f.name, COALESCE(f.icon,''), COALESCE(f.description,''),
		       (SELECT COUNT(*) FROM pam_entries e WHERE e.folder_id = f.id AND e.org_id = f.org_id),
		       f.created_at, f.updated_at
		  FROM pam_folders f
		 WHERE f.org_id = $1
		 ORDER BY f.name`, org.ID)
	if err != nil {
		s.logger.Error("handlePamListFolders: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list folders"})
		return
	}
	defer rows.Close()

	folders := []PamFolder{}
	for rows.Next() {
		var f PamFolder
		if err := rows.Scan(&f.ID, &f.ParentID, &f.Name, &f.Icon, &f.Description, &f.EntryCount, &f.CreatedAt, &f.UpdatedAt); err != nil {
			s.logger.Warn("handlePamListFolders: scan failed", zap.Error(err))
			continue
		}
		folders = append(folders, f)
	}
	c.JSON(http.StatusOK, gin.H{"folders": folders})
}

// handlePamCreateFolder — POST /pam/folders (admin).
func (s *Service) handlePamCreateFolder(c *gin.Context) {
	var req struct {
		ParentID    string `json:"parent_id"`
		Name        string `json:"name" binding:"required"`
		Icon        string `json:"icon"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	var id string
	err = s.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_folders (org_id, parent_id, name, icon, description, created_by)
		VALUES ($1, NULLIF($2,'')::uuid, $3, NULLIF($4,''), NULLIF($5,''), NULLIF($6,'')::uuid)
		RETURNING id`,
		org.ID, req.ParentID, strings.TrimSpace(req.Name), req.Icon, req.Description, c.GetString("user_id")).Scan(&id)
	if err != nil {
		s.logger.Error("handlePamCreateFolder: insert failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create folder"})
		return
	}

	s.logAuditEvent(c, "pam.folder_created", id, "pam_folder", map[string]interface{}{"name": req.Name})
	c.JSON(http.StatusCreated, gin.H{"id": id})
}

// handlePamUpdateFolder — PUT /pam/folders/:id (admin).
func (s *Service) handlePamUpdateFolder(c *gin.Context) {
	folderID := c.Param("id")
	var req struct {
		ParentID    string `json:"parent_id"`
		Name        string `json:"name" binding:"required"`
		Icon        string `json:"icon"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.ParentID == folderID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "folder cannot be its own parent"})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE pam_folders
		   SET parent_id = NULLIF($1,'')::uuid, name = $2, icon = NULLIF($3,''),
		       description = NULLIF($4,''), updated_at = NOW()
		 WHERE id = $5 AND org_id = $6`,
		req.ParentID, strings.TrimSpace(req.Name), req.Icon, req.Description, folderID, org.ID)
	if err != nil {
		s.logger.Error("handlePamUpdateFolder: update failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update folder"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "folder not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": folderID})
}

// handlePamDeleteFolder — DELETE /pam/folders/:id (admin). Child folders
// cascade; entries in the folder fall back to the root (folder_id NULL).
func (s *Service) handlePamDeleteFolder(c *gin.Context) {
	folderID := c.Param("id")
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	tag, err := s.db.Pool.Exec(ctx,
		`DELETE FROM pam_folders WHERE id = $1 AND org_id = $2`, folderID, org.ID)
	if err != nil {
		s.logger.Error("handlePamDeleteFolder: delete failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete folder"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "folder not found"})
		return
	}
	s.logAuditEvent(c, "pam.folder_deleted", folderID, "pam_folder", nil)
	c.Status(http.StatusNoContent)
}

// ---- Entry handlers ----

// pamEntrySelectColumns is the shared column list scanPamEntry expects.
const pamEntrySelectColumns = `
	e.id, COALESCE(e.folder_id::text,''), e.name, e.entry_type, COALESCE(e.description,''),
	e.tags, COALESCE(e.hostname,''), COALESCE(e.port,0), COALESCE(e.username,''),
	COALESCE(e.domain,''), COALESCE(e.url,''), e.settings,
	(e.vault_secret_id IS NOT NULL), COALESCE(e.credential_entry_id::text,''), COALESCE(ce.name,''),
	e.allow_reveal, e.require_approval, e.record_session, e.reach_mode,
	COALESCE(e.renderer,'guacamole'),
	e.dual_control_required, e.exclusive_checkout, e.break_glass_enabled,
	e.last_connected_at, e.connect_count, e.created_at, e.updated_at,
	e.require_moderator,
	e.rdp_cert_mode, e.rdp_cert_fingerprints, e.allow_copy, e.allow_paste, e.allow_file_transfer,
	COALESCE(e.vault_secret_id::text,'')`

type pamEntryScanner interface {
	Scan(dest ...any) error
}

func scanPamEntry(row pamEntryScanner) (*PamEntry, error) {
	var e PamEntry
	var settingsJSON []byte
	if err := row.Scan(
		&e.ID, &e.FolderID, &e.Name, &e.EntryType, &e.Description,
		&e.Tags, &e.Hostname, &e.Port, &e.Username,
		&e.Domain, &e.URL, &settingsJSON,
		&e.HasSecret, &e.CredentialEntryID, &e.CredentialEntryName,
		&e.AllowReveal, &e.RequireApproval, &e.RecordSession, &e.ReachMode,
		&e.Renderer,
		&e.DualControlRequired, &e.ExclusiveCheckout, &e.BreakGlassEnabled,
		&e.LastConnectedAt, &e.ConnectCount, &e.CreatedAt, &e.UpdatedAt,
		&e.RequireModerator,
		&e.RDPCertMode, &e.RDPCertFingerprints, &e.AllowCopy, &e.AllowPaste, &e.AllowFileTransfer, &e.VaultSecretID,
	); err != nil {
		return nil, err
	}
	if e.RDPCertFingerprints == nil {
		e.RDPCertFingerprints = []string{}
	}
	e.ZitiEnabled = e.ReachMode == "ziti"
	if len(settingsJSON) > 0 {
		_ = json.Unmarshal(settingsJSON, &e.Settings)
	}
	if e.Settings == nil {
		e.Settings = map[string]interface{}{}
	}
	maskPamSettings(e.Settings)
	if e.Tags == nil {
		e.Tags = []string{}
	}
	e.Kind = pamEntryTypeByName[e.EntryType].Kind
	return &e, nil
}

// handlePamListEntryTypes — GET /pam/entry-types (any authenticated user).
func (s *Service) handlePamListEntryTypes(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"types": pamEntryTypeCatalog})
}

// handlePamListEntries — GET /pam/entries?folder_id=&type=&q=&favorites=
// (any authenticated user). Admins see every entry in the org; other callers
// see only entries they hold a grant on (any action).
func (s *Service) handlePamListEntries(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")

	query := `
		SELECT ` + pamEntrySelectColumns + `,
		       EXISTS(SELECT 1 FROM pam_entry_favorites fav
		               WHERE fav.entry_id = e.id AND fav.user_id::text = $2)
		  FROM pam_entries e
		  LEFT JOIN pam_entries ce ON ce.id = e.credential_entry_id
		 WHERE e.org_id = $1`
	args := []interface{}{org.ID, userID}

	caller, ok := s.resolvePamCaller(c, org.ID)
	if !ok {
		return // resolvePamCaller already wrote the error
	}
	isAdmin := caller.Admin
	var roles, groups []string
	if !isAdmin {
		roles = pamCallerRoles(c)
		if roles == nil {
			roles = []string{}
		}
		var gerr error
		groups, gerr = s.userGroupIDs(ctx, org.ID, userID)
		if gerr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve access"})
			return
		}
		args = append(args, roles)
		rolesIdx := len(args)
		args = append(args, groups)
		groupsIdx := len(args)
		query += pamGrantVisibleSQL(2, rolesIdx, groupsIdx)
	}

	if folderID := c.Query("folder_id"); folderID != "" {
		args = append(args, folderID)
		query += fmt.Sprintf(" AND e.folder_id = $%d", len(args))
	}
	if entryType := c.Query("type"); entryType != "" {
		args = append(args, entryType)
		query += fmt.Sprintf(" AND e.entry_type = $%d", len(args))
	}
	if q := strings.TrimSpace(c.Query("q")); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		query += fmt.Sprintf(` AND (LOWER(e.name) LIKE $%d OR LOWER(COALESCE(e.hostname,'')) LIKE $%d
		   OR LOWER(COALESCE(e.description,'')) LIKE $%d
		   OR EXISTS (SELECT 1 FROM unnest(e.tags) tag WHERE LOWER(tag) LIKE $%d))`,
			len(args), len(args), len(args), len(args))
	}
	if c.Query("favorites") == "true" {
		query += ` AND EXISTS(SELECT 1 FROM pam_entry_favorites fav2
		                       WHERE fav2.entry_id = e.id AND fav2.user_id::text = $2)`
	}
	query += " ORDER BY e.name LIMIT 1000"

	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		s.logger.Error("handlePamListEntries: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list entries"})
		return
	}
	defer rows.Close()

	entries := []PamEntry{}
	for rows.Next() {
		var e PamEntry
		var settingsJSON []byte
		if err := rows.Scan(
			&e.ID, &e.FolderID, &e.Name, &e.EntryType, &e.Description,
			&e.Tags, &e.Hostname, &e.Port, &e.Username,
			&e.Domain, &e.URL, &settingsJSON,
			&e.HasSecret, &e.CredentialEntryID, &e.CredentialEntryName,
			&e.AllowReveal, &e.RequireApproval, &e.RecordSession, &e.ReachMode,
			&e.Renderer,
			&e.DualControlRequired, &e.ExclusiveCheckout, &e.BreakGlassEnabled,
			&e.LastConnectedAt, &e.ConnectCount, &e.CreatedAt, &e.UpdatedAt,
			&e.RequireModerator,
			&e.RDPCertMode, &e.RDPCertFingerprints, &e.AllowCopy, &e.AllowPaste, &e.AllowFileTransfer, &e.VaultSecretID,
			&e.Favorite,
		); err != nil {
			s.logger.Warn("handlePamListEntries: scan failed", zap.Error(err))
			continue
		}
		if e.RDPCertFingerprints == nil {
			e.RDPCertFingerprints = []string{}
		}
		e.ZitiEnabled = e.ReachMode == "ziti"
		if len(settingsJSON) > 0 {
			_ = json.Unmarshal(settingsJSON, &e.Settings)
		}
		if e.Settings == nil {
			e.Settings = map[string]interface{}{}
		}
		maskPamSettings(e.Settings)
		if e.Tags == nil {
			e.Tags = []string{}
		}
		e.Kind = pamEntryTypeByName[e.EntryType].Kind
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		s.logger.Error("handlePamListEntries: rows iteration failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list entries"})
		return
	}

	// Say which actions the caller holds on each entry. The list admits an
	// entry on a grant of any action, and connect, reveal and edit each check
	// their own, so a view-only grant would otherwise be offered a Connect
	// that answers 403 (#1010).
	if isAdmin {
		for i := range entries {
			entries[i].Actions = pamAllGrantActions()
		}
	} else {
		held, herr := s.pamHeldActions(ctx, org.ID, userID, roles, groups)
		if herr != nil {
			s.logger.Error("handlePamListEntries: actions query failed", zap.Error(herr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list entries"})
			return
		}
		for i := range entries {
			entries[i].Actions = held[entries[i].ID]
			if entries[i].Actions == nil {
				entries[i].Actions = []string{}
			}
		}
	}
	if caller.External {
		open, oerr := s.closedListEntries(ctx, org.ID, caller)
		if oerr != nil {
			s.logger.Error("handlePamListEntries: vendor list query failed", zap.Error(oerr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list entries"})
			return
		}
		shown := entries[:0]
		for i := range entries {
			if open != nil && !open[entries[i].ID] {
				continue // not open to the caller's vendor (I11)
			}
			presentPamEntryToExternal(&entries[i])
			shown = append(shown, entries[i])
		}
		entries = shown
	}

	c.JSON(http.StatusOK, gin.H{"entries": entries})
}

// pamAllGrantActions lists every grant action, sorted.
func pamAllGrantActions() []string {
	all := make([]string, 0, len(pamGrantActions))
	for a := range pamGrantActions {
		all = append(all, a)
	}
	sort.Strings(all)
	return all
}

// pamHeldActions returns, per entry, the actions the user's live grants give
// them: their own grants and those of their roles and groups, as
// pamEntryAllowed matches them.
func (s *Service) pamHeldActions(ctx context.Context, orgID, userID string, roles, groups []string) (map[string][]string, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT g.entry_id::text, array_agg(DISTINCT a ORDER BY a)
		  FROM pam_entry_grants g, unnest(g.actions) a
		 WHERE g.org_id = $1
		   AND (g.expires_at IS NULL OR g.expires_at > NOW())
		   AND ((g.principal_type = 'user' AND g.principal_id = $2)
		     OR (g.principal_type = 'role' AND g.principal_id = ANY($3))
		     OR (g.principal_type = 'group' AND g.principal_id = ANY($4)))
		 GROUP BY g.entry_id`, orgID, userID, roles, groups)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	held := map[string][]string{}
	for rows.Next() {
		var entryID string
		var actions []string
		if err := rows.Scan(&entryID, &actions); err != nil {
			return nil, err
		}
		held[entryID] = actions
	}
	return held, rows.Err()
}

// handlePamGetEntry — GET /pam/entries/:id (view grant or admin). Never
// returns secret material.
func (s *Service) handlePamGetEntry(c *gin.Context) {
	entryID := c.Param("id")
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
	if !caller.Admin {
		ok, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, caller.UserID, pamCallerRoles(c), "view")
		if aclErr != nil || !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "not permitted"})
			return
		}
	}

	row := s.db.Pool.QueryRow(ctx, `
		SELECT `+pamEntrySelectColumns+`
		  FROM pam_entries e
		  LEFT JOIN pam_entries ce ON ce.id = e.credential_entry_id
		 WHERE e.id = $1 AND e.org_id = $2`, entryID, org.ID)
	entry, err := scanPamEntry(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("handlePamGetEntry: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
		return
	}
	if caller.External {
		open, oerr := s.closedListEntries(ctx, org.ID, caller)
		if oerr != nil {
			s.logger.Error("handlePamGetEntry: vendor list query failed", zap.Error(oerr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
			return
		}
		if open != nil && !open[entry.ID] {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		presentPamEntryToExternal(entry)
	}
	c.JSON(http.StatusOK, entry)
}

// validateCredentialLink checks a credential_entry_id points at a same-org
// credential-kind entry and not at the entry itself.
func (s *Service) validateCredentialLink(ctx context.Context, orgID, entryID, credentialEntryID string) error {
	if credentialEntryID == "" {
		return nil
	}
	if credentialEntryID == entryID {
		return errors.New("entry cannot link itself as credential")
	}
	var credType string
	err := s.db.Pool.QueryRow(ctx,
		`SELECT entry_type FROM pam_entries WHERE id = $1 AND org_id = $2`,
		credentialEntryID, orgID).Scan(&credType)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("credential entry not found")
		}
		return err
	}
	if pamEntryTypeByName[credType].Kind != "credential" {
		return fmt.Errorf("linked entry %q is not a credential entry", credType)
	}
	return nil
}

// storePamSecret seals a secret payload into the vault for an entry. Returns
// the vault_secrets id.
func (s *Service) storePamSecret(ctx context.Context, entryID, entryType, name, secret, userID string) (string, error) {
	if s.vaultSvc == nil {
		return "", errors.New("credential vault is not configured")
	}
	meta, err := s.vaultSvc.Store(ctx, vault.StoreInput{
		Name:        "pam:" + entryID,
		Type:        pamVaultSecretType(entryType),
		Description: "PAM entry secret: " + name,
		Value:       []byte(secret),
		Metadata:    map[string]interface{}{"pam_entry_id": entryID},
		CreatedBy:   userID,
	})
	if err != nil {
		return "", err
	}
	return meta.ID, nil
}

// handlePamCreateEntry — POST /pam/entries (admin).
func (s *Service) handlePamCreateEntry(c *gin.Context) {
	var req pamEntryUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	typeInfo, err := validatePamEntry(&req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")

	if typeInfo.Protocol != "" && refusedJudgement(c, "hostname", pamTargetRefusal(ctx, req.Hostname, false)) {
		return
	}
	// A new entry has nothing stored for a placeholder to stand for.
	if f := restorePamSettings(req.Settings, nil); f != nil {
		f.writeJSON(c)
		return
	}
	if f := pamSettingsRefusal(req.Settings, nil, false); f != nil {
		f.writeJSON(c)
		return
	}
	if refusedJudgement(c, "gateway-hostname", pamTargetRefusal(ctx, pamGatewayHost(req.Settings), false)) {
		return
	}

	entryID := uuid.New().String()

	policy, err := resolvePamSessionPolicy(&req, typeInfo.Protocol, pamDefaultSessionPolicy())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.validateCredentialLink(ctx, org.ID, entryID, req.CredentialEntryID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Seal the secret first so the entry never exists pointing at nothing;
	// compensate by deleting the secret if the entry INSERT fails.
	vaultSecretID := ""
	if req.Secret != "" {
		vaultSecretID, err = s.storePamSecret(ctx, entryID, req.EntryType, req.Name, req.Secret, userID)
		if err != nil {
			s.logger.Error("handlePamCreateEntry: secret store failed", zap.Error(err))
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to store secret"})
			return
		}
	}

	settingsJSON, _ := json.Marshal(req.Settings)
	if req.Settings == nil {
		settingsJSON = []byte("{}")
	}
	if req.Tags == nil {
		req.Tags = []string{}
	}

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO pam_entries (id, org_id, folder_id, name, entry_type, description, tags,
		                         hostname, port, username, domain, url, settings,
		                         vault_secret_id, credential_entry_id,
		                         allow_reveal, require_approval, record_session, renderer, created_by,
		                         dual_control_required, exclusive_checkout, break_glass_enabled, require_moderator,
		                         rdp_cert_mode, rdp_cert_fingerprints, allow_copy, allow_paste, allow_file_transfer)
		VALUES ($1, $2, NULLIF($3,'')::uuid, $4, $5, NULLIF($6,''), $7,
		        NULLIF($8,''), NULLIF($9,0), NULLIF($10,''), NULLIF($11,''), NULLIF($12,''), $13,
		        NULLIF($14,'')::uuid, NULLIF($15,'')::uuid,
		        $16, $17, $18, $19, NULLIF($20,'')::uuid,
		        $21, $22, $23, COALESCE($24::boolean, false),
		        $25, $26, $27, $28, $29)`,
		entryID, org.ID, req.FolderID, req.Name, req.EntryType, req.Description, req.Tags,
		req.Hostname, pamDefaultPort(req.EntryType, req.Port), req.Username, req.Domain, req.URL, settingsJSON,
		vaultSecretID, req.CredentialEntryID,
		req.AllowReveal, req.RequireApproval, req.RecordSession, pamNormalizeRenderer(req.Renderer, req.EntryType), userID,
		req.DualControlRequired, req.ExclusiveCheckout, req.BreakGlassEnabled, req.RequireModerator,
		policy.RDPCertMode, policy.RDPCertFingerprints, policy.AllowCopy, policy.AllowPaste, policy.AllowFileTransfer)
	if err != nil {
		if vaultSecretID != "" && s.vaultSvc != nil {
			if delErr := s.vaultSvc.Delete(ctx, vaultSecretID); delErr != nil {
				s.logger.Warn("handlePamCreateEntry: orphan secret cleanup failed",
					zap.String("secret_id", vaultSecretID), zap.Error(delErr))
			}
		}
		s.logger.Error("handlePamCreateEntry: insert failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create entry"})
		return
	}

	s.logAuditEvent(c, "pam.entry_created", entryID, "pam_entry", map[string]interface{}{
		"name": req.Name, "entry_type": req.EntryType, "kind": typeInfo.Kind,
		"has_secret": vaultSecretID != "", "require_moderator": req.RequireModerator != nil && *req.RequireModerator,
		"rdp_cert_mode": policy.RDPCertMode, "allow_copy": policy.AllowCopy, "allow_paste": policy.AllowPaste,
		"allow_file_transfer": policy.AllowFileTransfer,
	})
	c.JSON(http.StatusCreated, gin.H{"id": entryID})
}

// handlePamUpdateEntry — PUT /pam/entries/:id (edit grant or admin). A
// non-empty secret appends a new vault version (or creates the secret when
// the entry had none).
func (s *Service) handlePamUpdateEntry(c *gin.Context) {
	entryID := c.Param("id")
	var req pamEntryUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	typeInfo, err := validatePamEntry(&req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")

	if !s.pamCallerIsAdmin(c) {
		ok, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, userID, pamCallerRoles(c), "edit")
		if aclErr != nil || !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "not permitted"})
			return
		}
	}

	// The stored entry_type is immutable (it decides the vault secret type and
	// launch behaviour); reject mismatches instead of silently converting.
	var currentType, currentSecretID, curCredentialID, curHost, reachMode, zitiService string
	var curPort int
	var curSettings []byte
	var curPolicy pamSessionPolicy
	var cur pamEntryProtection
	var curRenderer, curURL, curUsername, curDomain string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT entry_type, COALESCE(vault_secret_id::text,''),
		        rdp_cert_mode, rdp_cert_fingerprints, allow_copy, allow_paste, allow_file_transfer,
		        COALESCE(hostname,''), COALESCE(port,0), reach_mode, COALESCE(ziti_service_name,''), settings,
		        COALESCE(credential_entry_id::text,''),
		        COALESCE(folder_id::text,''), COALESCE(tags,'{}'), allow_reveal, require_approval, record_session,
		        require_moderator, dual_control_required, exclusive_checkout, break_glass_enabled,
		        COALESCE(renderer,''), COALESCE(url,''), COALESCE(username,''), COALESCE(domain,'')
		   FROM pam_entries WHERE id = $1 AND org_id = $2`,
		entryID, org.ID).Scan(&currentType, &currentSecretID,
		&curPolicy.RDPCertMode, &curPolicy.RDPCertFingerprints,
		&curPolicy.AllowCopy, &curPolicy.AllowPaste, &curPolicy.AllowFileTransfer,
		&curHost, &curPort, &reachMode, &zitiService, &curSettings, &curCredentialID,
		&cur.folderID, &cur.tags, &cur.allowReveal, &cur.requireApproval, &cur.recordSession,
		&cur.requireModerator, &cur.dualControl, &cur.exclusive, &cur.breakGlass,
		&curRenderer, &curURL, &curUsername, &curDomain)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("handlePamUpdateEntry: lookup failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
		return
	}
	if currentType != req.EntryType {
		c.JSON(http.StatusBadRequest, gin.H{"error": "entry_type cannot be changed"})
		return
	}
	if curPolicy.RDPCertFingerprints == nil {
		curPolicy.RDPCertFingerprints = []string{}
	}
	policy, err := resolvePamSessionPolicy(&req, typeInfo.Protocol, curPolicy)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	port := pamDefaultPort(req.EntryType, req.Port)
	if !s.pamCallerIsAdmin(c) {
		was := pamStoredCredential{curHost, pamDefaultPort(req.EntryType, curPort), pamURLOrigin(curURL),
			curUsername, curDomain, currentSecretID, curCredentialID}
		next := pamStoredCredential{req.Hostname, port, pamURLOrigin(req.URL),
			req.Username, req.Domain, currentSecretID, req.CredentialEntryID}
		rotated := false
		if currentSecretID != "" {
			if err := s.db.Pool.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM credential_rotation_policies WHERE secret_id = $1 AND org_id = $2)`,
				currentSecretID, org.ID).Scan(&rotated); err != nil {
				s.logger.Error("handlePamUpdateEntry: rotation lookup failed", zap.Error(err))
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
				return
			}
		}
		if f := pamEditorRetargetRefusal(was, next, req.Secret != "", rotated); f != nil {
			f.writeJSON(c)
			return
		}
	}
	if err := s.validateCredentialLink(ctx, org.ID, entryID, req.CredentialEntryID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if typeInfo.Protocol != "" && refusedJudgement(c, "hostname", pamTargetRefusal(ctx, req.Hostname, reachMode == "ziti")) {
		return
	}

	overlay := reachMode == "ziti"
	stored := decodePamSettings(curSettings)
	if f := restorePamSettings(req.Settings, stored); f != nil {
		f.writeJSON(c)
		return
	}
	if !s.pamCallerIsAdmin(c) {
		cur.renderer = pamNormalizeRenderer(curRenderer, req.EntryType)
		cur.policy, cur.settings = curPolicy, stored
		next := pamEntryProtection{
			folderID: req.FolderID, tags: req.Tags,
			allowReveal: req.AllowReveal, requireApproval: req.RequireApproval, recordSession: req.RecordSession,
			// As the row will read below.
			requireModerator: cur.requireModerator,
			dualControl:      req.DualControlRequired, exclusive: req.ExclusiveCheckout, breakGlass: req.BreakGlassEnabled,
			renderer: pamNormalizeRenderer(req.Renderer, req.EntryType),
			policy:   policy, settings: req.Settings,
		}
		if req.RequireModerator != nil {
			next.requireModerator = *req.RequireModerator
		}
		next.requireModerator = next.requireModerator && typeInfo.Protocol != ""
		if overlay {
			cur.overlayHost, cur.overlayPort = curHost, pamDefaultPort(req.EntryType, curPort)
			next.overlayHost, next.overlayPort = req.Hostname, port
		}
		if field := pamEditorPolicyChange(cur, next); field != "" {
			writePamPolicyRefusal(c, field)
			return
		}
	}
	if f := pamSettingsRefusal(req.Settings, stored, overlay); f != nil {
		f.writeJSON(c)
		return
	}
	if !overlay && refusedJudgement(c, "gateway-hostname", pamTargetRefusal(ctx, pamGatewayHost(req.Settings), false)) {
		return
	}

	// An entry on the overlay is reached where its service's host.v1 config
	// says, not where the row does. A new address goes to the controller first,
	// before anything is written here, and again with the row below. If the save
	// fails, the service is put back to what the row says.
	saved := false
	moved := reachMode == "ziti" && (req.Hostname != curHost || port != curPort)
	if moved {
		if req.Hostname == "" || port == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "an entry on the OpenZiti overlay needs a hostname and port"})
			return
		}
		zm := s.ziti()
		if zm == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "OpenZiti is not connected, so the entry's target cannot be changed",
				"code": "ziti_unavailable"})
			return
		}
		defer func() {
			if saved {
				return
			}
			if err := s.restoreOverlayTarget(ctx, org.ID, entryID); err != nil {
				s.logger.Warn("handlePamUpdateEntry: could not put the overlay target back",
					zap.String("entry_id", logsafe.Clean(entryID)), zap.Error(err))
			}
		}()
		if err := zm.retargetHostService(ctx, zitiService, req.Hostname, port); err != nil {
			s.logger.Error("handlePamUpdateEntry: could not change the overlay target",
				zap.String("entry_id", logsafe.Clean(entryID)), zap.Error(err))
			c.JSON(http.StatusBadGateway, gin.H{"error": "the OpenZiti controller could not be updated, so the entry is unchanged"})
			return
		}
	}

	// Secret rotation-by-hand: a new version on an existing secret, or the
	// first secret when the entry had none. A save that is refused leaves the
	// vault as it was: a first secret is deleted again, and a new version is
	// written in the row's own transaction.
	vaultSecretID := currentSecretID
	if req.Secret != "" && currentSecretID != "" && s.vaultSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "credential vault is not configured"})
		return
	}
	if req.Secret != "" && currentSecretID == "" {
		vaultSecretID, err = s.storePamSecret(ctx, entryID, req.EntryType, req.Name, req.Secret, userID)
		if err != nil {
			s.logger.Error("handlePamUpdateEntry: secret store failed", zap.Error(err))
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "failed to store secret"})
			return
		}
		defer func() {
			if saved {
				return
			}
			if err := s.vaultSvc.Delete(context.WithoutCancel(ctx), vaultSecretID); err != nil {
				s.logger.Warn("handlePamUpdateEntry: orphan secret cleanup failed",
					zap.String("secret_id", vaultSecretID), zap.Error(err))
			}
		}()
	}

	settingsJSON, _ := json.Marshal(req.Settings)
	if req.Settings == nil {
		settingsJSON = []byte("{}")
	}
	if req.Tags == nil {
		req.Tags = []string{}
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		s.logger.Error("handlePamUpdateEntry: begin failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update entry"})
		return
	}
	// Runs before the overlay target is put back, which locks the row again.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// What was decided on above must still be the row's: an entry moved, put on
	// or taken off the overlay, or given another secret, link, settings, URL,
	// folder or protection by someone else meanwhile is not saved.
	tag, err := tx.Exec(ctx, `
		UPDATE pam_entries
		   SET folder_id = NULLIF($1,'')::uuid, name = $2, description = NULLIF($3,''), tags = $4,
		       hostname = NULLIF($5,''), port = NULLIF($6,0), username = NULLIF($7,''),
		       domain = NULLIF($8,''), url = NULLIF($9,''), settings = $10,
		       vault_secret_id = NULLIF($11,'')::uuid, credential_entry_id = NULLIF($12,'')::uuid,
		       allow_reveal = $13, require_approval = $14, record_session = $15,
		       renderer = $18,
		       dual_control_required = $19, exclusive_checkout = $20, break_glass_enabled = $21,
		       require_moderator = ($23::boolean AND COALESCE($22::boolean, require_moderator)),
		       rdp_cert_mode = $24, rdp_cert_fingerprints = $25,
		       allow_copy = $26, allow_paste = $27, allow_file_transfer = $28,
		       updated_at = NOW()
		 WHERE id = $16 AND org_id = $17 AND reach_mode = $29
		   AND COALESCE(hostname,'') = $30 AND COALESCE(port,0) = $31
		   AND settings IS NOT DISTINCT FROM $32::jsonb
		   AND COALESCE(vault_secret_id::text,'') = $33 AND COALESCE(credential_entry_id::text,'') = $34
		   AND (COALESCE(folder_id::text,''), COALESCE(tags,'{}'), allow_reveal, require_approval, record_session,
		        require_moderator, dual_control_required, exclusive_checkout, break_glass_enabled,
		        COALESCE(renderer,''), COALESCE(url,''), COALESCE(username,''), COALESCE(domain,''),
		        rdp_cert_mode, COALESCE(rdp_cert_fingerprints,'{}'), allow_copy, allow_paste, allow_file_transfer)
		     = ($35::text, $36::text[], $37::boolean, $38::boolean, $39::boolean,
		        $40::boolean, $41::boolean, $42::boolean, $43::boolean,
		        $44::text, $45::text, $51::text, $52::text,
		        $46::text, $47::text[], $48::boolean, $49::boolean, $50::boolean)`,
		req.FolderID, req.Name, req.Description, req.Tags,
		req.Hostname, port, req.Username,
		req.Domain, req.URL, settingsJSON,
		vaultSecretID, req.CredentialEntryID,
		req.AllowReveal, req.RequireApproval, req.RecordSession,
		entryID, org.ID, pamNormalizeRenderer(req.Renderer, req.EntryType),
		req.DualControlRequired, req.ExclusiveCheckout, req.BreakGlassEnabled,
		// Left out, the requirement stays; an entry that opens no session
		// cannot keep one.
		req.RequireModerator, typeInfo.Protocol != "",
		policy.RDPCertMode, policy.RDPCertFingerprints, policy.AllowCopy, policy.AllowPaste, policy.AllowFileTransfer,
		reachMode, curHost, curPort, curSettings, currentSecretID, curCredentialID,
		cur.folderID, cur.tags, cur.allowReveal, cur.requireApproval, cur.recordSession,
		cur.requireModerator, cur.dualControl, cur.exclusive, cur.breakGlass,
		curRenderer, curURL,
		curPolicy.RDPCertMode, curPolicy.RDPCertFingerprints,
		curPolicy.AllowCopy, curPolicy.AllowPaste, curPolicy.AllowFileTransfer, curUsername, curDomain)
	if err != nil {
		s.logger.Error("handlePamUpdateEntry: update failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update entry"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "the entry was changed or removed meanwhile; load it again"})
		return
	}
	if moved {
		err = s.pointOverlayAtEntry(ctx, tx, org.ID, entryID)
	}
	newVersion := 0
	if err == nil && req.Secret != "" && currentSecretID != "" {
		var verr error
		if newVersion, verr = s.vaultSvc.NewVersionTx(ctx, tx, currentSecretID, []byte(req.Secret), userID); verr != nil {
			s.logger.Error("handlePamUpdateEntry: secret version failed", zap.Error(verr))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update secret"})
			return
		}
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		s.logger.Error("handlePamUpdateEntry: save failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update entry"})
		return
	}
	saved = true
	if newVersion > 0 {
		s.vaultSvc.RecordNewVersion(ctx, currentSecretID, newVersion, userID)
	}

	s.logAuditEvent(c, "pam.entry_updated", entryID, "pam_entry", map[string]interface{}{
		"name": req.Name, "secret_rotated": req.Secret != "",
	})
	if changes := pamSessionPolicyChanges(curPolicy, policy); len(changes) > 0 {
		changes["name"] = req.Name
		changes["loosened"] = pamSessionPolicyLoosened(curPolicy, policy)
		s.logAuditEvent(c, "pam.entry_policy_changed", entryID, "pam_entry", changes)
	}
	c.JSON(http.StatusOK, gin.H{"id": entryID})
}

// deletePamEntryConnections deletes the entry's brokered connections, found by
// name on each broker: the brokers number their connections independently, so
// a stored id names nothing on the other. Best-effort.
func (s *Service) deletePamEntryConnections(ctx context.Context, entryID string) {
	name := "pam-" + strings.ToLower(entryID)
	for _, b := range s.guacBrokers() {
		conns, err := b.client.ListConnections(ctx)
		if err != nil {
			s.logger.Warn("handlePamDeleteEntry: guacamole connections could not be listed",
				zap.String("broker", b.name), zap.Error(err))
			continue
		}
		for _, conn := range conns {
			if conn.Name != name && !strings.HasPrefix(conn.Name, name+"-") {
				continue
			}
			if err := b.client.DeleteConnection(conn.ID); err != nil {
				s.logger.Warn("handlePamDeleteEntry: guacamole connection delete failed",
					zap.String("guac_conn_id", conn.ID), zap.Error(err))
			}
		}
	}
}

// handlePamDeleteEntry — DELETE /pam/entries/:id (admin). Deletes the vault
// secret (cryptographic erasure) and the per-entry Guacamole connection.
func (s *Service) handlePamDeleteEntry(c *gin.Context) {
	entryID := c.Param("id")
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	var secretID, zitiServiceName string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(vault_secret_id::text,''), COALESCE(ziti_service_name,'')
		   FROM pam_entries WHERE id = $1 AND org_id = $2`, entryID, org.ID).
		Scan(&secretID, &zitiServiceName)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("handlePamDeleteEntry: lookup failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
		return
	}

	// The session rows go with the entry, and no control would find a session
	// left running: they end first, or the entry stays.
	if !s.endLivePamSessionsOfEntry(c, org.ID, entryID, false) {
		return
	}

	tag, err := s.db.Pool.Exec(ctx,
		`DELETE FROM pam_entries WHERE id = $1 AND org_id = $2`, entryID, org.ID)
	if err != nil {
		s.logger.Error("handlePamDeleteEntry: delete failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete entry"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
		return
	}

	// Best-effort teardown of the secret and the brokered connection. The
	// entry row is already gone; failures leave only inert residue (an
	// unreferenced ciphertext / an unused guacamole connection).
	if secretID != "" && s.vaultSvc != nil {
		if err := s.vaultSvc.Delete(ctx, secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
			s.logger.Warn("handlePamDeleteEntry: vault secret delete failed",
				zap.String("secret_id", secretID), zap.Error(err))
		}
	}
	s.deletePamEntryConnections(ctx, entryID)
	// Tear down the per-entry OpenZiti overlay service (host.v1 + bind/dial/serp)
	// so a ziti-reach entry leaves no orphaned service/policies on the controller.
	if zitiServiceName != "" {
		if zm := s.ziti(); zm != nil {
			if err := zm.TeardownZitiServiceByName(ctx, zitiServiceName); err != nil {
				s.logger.Warn("handlePamDeleteEntry: ziti service teardown failed",
					zap.String("service", logsafe.Clean(zitiServiceName)), zap.Error(err))
			}
		}
	}

	s.logAuditEvent(c, "pam.entry_deleted", entryID, "pam_entry", map[string]interface{}{
		"had_secret": secretID != "", "had_ziti": zitiServiceName != "",
	})
	c.Status(http.StatusNoContent)
}

// ---- Favorites ----

// handlePamFavoriteEntry — POST /pam/entries/:id/favorite.
func (s *Service) handlePamFavoriteEntry(c *gin.Context) {
	s.setPamFavorite(c, true)
}

// handlePamUnfavoriteEntry — DELETE /pam/entries/:id/favorite.
func (s *Service) handlePamUnfavoriteEntry(c *gin.Context) {
	s.setPamFavorite(c, false)
}

func (s *Service) setPamFavorite(c *gin.Context, favorite bool) {
	entryID := c.Param("id")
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

	if favorite {
		_, err = s.db.Pool.Exec(ctx, `
			INSERT INTO pam_entry_favorites (org_id, entry_id, user_id)
			SELECT $1, id, $3::uuid FROM pam_entries WHERE id = $2 AND org_id = $1
			ON CONFLICT (entry_id, user_id) DO NOTHING`, org.ID, entryID, userID)
	} else {
		_, err = s.db.Pool.Exec(ctx,
			`DELETE FROM pam_entry_favorites WHERE org_id = $1 AND entry_id = $2 AND user_id::text = $3`,
			org.ID, entryID, userID)
	}
	if err != nil {
		s.logger.Error("setPamFavorite: exec failed", zap.Bool("favorite", favorite), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update favorite"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"favorite": favorite})
}

// ---- Grants ----

// handlePamListEntryGrants — GET /pam/entries/:id/grants (admin).
func (s *Service) handlePamListEntryGrants(c *gin.Context) {
	entryID := c.Param("id")
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, principal_type, principal_id, actions, expires_at, COALESCE(granted_by::text,''),
		       COALESCE(request_id::text,''), created_at
		  FROM pam_entry_grants
		 WHERE org_id = $1 AND entry_id = $2
		 ORDER BY principal_type, principal_id, request_id NULLS FIRST`, org.ID, entryID)
	if err != nil {
		s.logger.Error("handlePamListEntryGrants: query failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list grants"})
		return
	}
	defer rows.Close()

	type grantRow struct {
		ID            string     `json:"id"`
		PrincipalType string     `json:"principal_type"`
		PrincipalID   string     `json:"principal_id"`
		Actions       []string   `json:"actions"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty"`
		GrantedBy     string     `json:"granted_by,omitempty"`
		// RequestID names the access request a grant fulfils (migration
		// v216); empty for a grant an administrator wrote.
		RequestID string    `json:"request_id,omitempty"`
		CreatedAt time.Time `json:"created_at"`
	}
	grants := []grantRow{}
	for rows.Next() {
		var g grantRow
		if err := rows.Scan(&g.ID, &g.PrincipalType, &g.PrincipalID, &g.Actions, &g.ExpiresAt, &g.GrantedBy, &g.RequestID, &g.CreatedAt); err != nil {
			s.logger.Warn("handlePamListEntryGrants: scan failed", zap.Error(err))
			continue
		}
		grants = append(grants, g)
	}
	c.JSON(http.StatusOK, gin.H{"grants": grants})
}

// handlePamAddEntryGrant — POST /pam/entries/:id/grants (admin).
func (s *Service) handlePamAddEntryGrant(c *gin.Context) {
	entryID := c.Param("id")
	var req struct {
		PrincipalType string     `json:"principal_type" binding:"required"`
		PrincipalID   string     `json:"principal_id" binding:"required"`
		Actions       []string   `json:"actions" binding:"required"`
		ExpiresAt     *time.Time `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.PrincipalType != "user" && req.PrincipalType != "role" && req.PrincipalType != "group" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "principal_type must be user, role, or group"})
		return
	}
	if len(req.Actions) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "actions is required"})
		return
	}
	for _, a := range req.Actions {
		if !pamGrantActions[a] {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unsupported action %q", a)})
			return
		}
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	var id string
	err = s.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, granted_by, expires_at)
		SELECT $1, id, $3, $4, $5, NULLIF($6,'')::uuid, $7 FROM pam_entries WHERE id = $2 AND org_id = $1
		ON CONFLICT (entry_id, principal_type, principal_id) WHERE request_id IS NULL AND engagement_id IS NULL
		DO UPDATE SET actions = EXCLUDED.actions, expires_at = EXCLUDED.expires_at
		RETURNING id`,
		org.ID, entryID, req.PrincipalType, req.PrincipalID, req.Actions,
		c.GetString("user_id"), req.ExpiresAt).Scan(&id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("handlePamAddEntryGrant: insert failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to add grant"})
		return
	}

	s.logAuditEvent(c, "pam.entry_grant_added", entryID, "pam_entry", map[string]interface{}{
		"principal": req.PrincipalType + ":" + req.PrincipalID, "actions": req.Actions,
	})
	// Best-effort: tell the granted user (or every member of a granted group).
	s.notifyPamGrant(ctx, org.ID, entryID, req.PrincipalType, req.PrincipalID)
	c.JSON(http.StatusCreated, gin.H{"id": id})
}

// handlePamRemoveEntryGrant — DELETE /pam/entries/:id/grants/:grantId (admin).
func (s *Service) handlePamRemoveEntryGrant(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	tag, err := s.db.Pool.Exec(ctx,
		`DELETE FROM pam_entry_grants WHERE id = $1 AND entry_id = $2 AND org_id = $3`,
		c.Param("grantId"), c.Param("id"), org.ID)
	if err != nil {
		s.logger.Error("handlePamRemoveEntryGrant: delete failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to remove grant"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "grant not found"})
		return
	}
	s.logAuditEvent(c, "pam.entry_grant_removed", c.Param("id"), "pam_entry",
		map[string]interface{}{"grant_id": c.Param("grantId")})
	c.Status(http.StatusNoContent)
}

// ---- Reveal ----

// handlePamRevealEntry — POST /pam/entries/:id/reveal {reason} — returns the
// entry's secret plaintext, once, to a permitted caller.
//
// This is the ONLY path that ever hands PAM secret material to a human, and
// it is double-gated: the entry must have allow_reveal=true (the flag is
// enforced for admins too — an entry provisioned for injection-only access
// stays password-less for everyone until an audited edit flips the flag),
// and non-admin callers additionally need a `reveal` grant. Every reveal is
// reason-stamped, ledgered in vault_checkouts, and audited.
func (s *Service) handlePamRevealEntry(c *gin.Context) {
	entryID := c.Param("id")
	var req struct {
		Reason string `json:"reason" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "reason is required"})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	// An external user is never shown a credential (I5), whatever the entry
	// allows and whatever they hold: asked first, so the answer is the same
	// for every entry, one that does not exist included.
	if s.refuseExternalCaller(c, org.ID, externalid.ErrRevealForbidden, "pam.reveal_denied", entryID, "pam_entry",
		map[string]interface{}{"entry_id": entryID, "path": "reveal"}) {
		return
	}

	var secretID, credentialEntryID string
	var allowReveal bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT COALESCE(vault_secret_id::text,''), COALESCE(credential_entry_id::text,''), allow_reveal
		  FROM pam_entries WHERE id = $1 AND org_id = $2`, entryID, org.ID).
		Scan(&secretID, &credentialEntryID, &allowReveal)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
			return
		}
		s.logger.Error("handlePamRevealEntry: lookup failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load entry"})
		return
	}
	if secretID == "" {
		if credentialEntryID != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "entry uses a linked credential; reveal the credential entry instead"})
			return
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "entry has no stored secret"})
		return
	}
	if !allowReveal {
		c.JSON(http.StatusForbidden, gin.H{"error": "reveal is disabled for this entry (injection-only access)"})
		return
	}
	if !s.pamCallerIsAdmin(c) {
		ok, aclErr := s.pamEntryAllowed(ctx, org.ID, entryID, userID, pamCallerRoles(c), "reveal")
		if aclErr != nil || !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "not permitted"})
			return
		}
	}
	if s.vaultSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "credential vault is not configured"})
		return
	}

	// v105 checkout controls: exclusivity + dual-control (two-person rule).
	// A dual-control entry returns 202 until a second admin authorizes the
	// checkout; an exclusive entry returns 409 while another principal holds it.
	if proceed, status, body := s.pamCheckoutGate(ctx, org.ID, entryID, userID, "reveal", req.Reason); !proceed {
		c.JSON(status, body)
		return
	}

	leaseID, holder, err := s.pamClaimCheckout(ctx, org.ID, entryID, userID, "reveal", req.Reason)
	if err != nil {
		s.logger.Error("handlePamRevealEntry: checkout not recorded", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to record the checkout"})
		return
	}
	if holder != "" {
		c.JSON(http.StatusConflict, gin.H{"error": "entry is exclusively checked out by another user", "held_by": holder})
		return
	}

	// PAM's entry-level ACL above is the authorization; pass isAdmin=true so
	// the vault does not also require a vault_access_grants row (these
	// entry-backing secrets have none). Reveal still records the checkout
	// lease and the vault.reveal audit event.
	pt, err := s.vaultSvc.Reveal(ctx, secretID, userID, pamCallerRoles(c), req.Reason, true)
	if err != nil {
		s.pamReleaseLease(ctx, org.ID, leaseID)
		if errors.Is(err, vault.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "secret not found"})
			return
		}
		s.logger.Error("handlePamRevealEntry: reveal failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to reveal secret"})
		return
	}

	s.logAuditEvent(c, "pam.entry_revealed", entryID, "pam_entry", map[string]interface{}{
		"entry_id": entryID, "reason": req.Reason, "user_id": userID,
		// Secret value intentionally omitted.
	})

	// Returned once; never logged. Same encoder-buffer caveat as vault reveal.
	c.JSON(http.StatusOK, gin.H{"value": string(pt)})
	for i := range pt {
		pt[i] = 0
	}
}
