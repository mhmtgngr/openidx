package access

import (
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
)

// WHAT MAY BE SAVED IN AN ENTRY'S SETTINGS, AND WHO MAY CHANGE AN ENTRY.
//
// A launch hands guacd every setting that is not reserved
// (pamReservedGuacParams), leaving out of a recorded session what would thin
// its recording. Saving one of those is refused too, so that it is not stored
// looking as if it did something.
//
// An edit grant is for describing an entry and keeping its connection details.
// What an administrator decided about its protection is not its holder's to
// change: who may see the secret, what a session needs and records, what
// crosses it, the folder and tags that command rules are scoped to, and any
// setting that is not one of pamEditorSettings.

// pamEditorSettings are the settings an editor who is not an administrator may
// add, change or remove: how the session looks and types. Any other is an
// administrator's, one added later included until it is listed here.
var pamEditorSettings = map[string]bool{
	"color-depth": true, "color-scheme": true, "font-name": true, "font-size": true,
	"width": true, "height": true, "dpi": true, "resize-method": true,
	"scrollback": true, "backspace": true, "terminal-type": true,
	"locale": true, "timezone": true, "server-layout": true,
	"cursor": true, "swap-red-blue": true, "force-lossless": true,
	"enable-wallpaper": true, "enable-theming": true, "enable-font-smoothing": true,
	"enable-full-window-drag": true, "enable-desktop-composition": true, "enable-menu-animations": true,
	"client-name": true, "server-alive-interval": true,
}

// pamEntryProtection is what an administrator decides about an entry, as the
// row holds it or as a save would leave it.
type pamEntryProtection struct {
	folderID         string
	tags             []string
	allowReveal      bool
	requireApproval  bool
	recordSession    bool
	requireModerator bool
	dualControl      bool
	exclusive        bool
	breakGlass       bool
	renderer         string // normalized
	policy           pamSessionPolicy
	settings         map[string]interface{}
	// The overlay's service sends the routers to an entry's address, so on an
	// entry there the address is what an administrator published. Both are
	// left zero off the overlay.
	overlayHost string
	overlayPort int
}

// pamEditorPolicyChange names the first field of an entry's protection that a
// save would change, or "". An editor who is not an administrator is refused
// such a save.
func pamEditorPolicyChange(cur, next pamEntryProtection) string {
	for _, f := range []struct {
		name string
		same bool
	}{
		// A folder's id reads the same in either case.
		{"folder_id", strings.EqualFold(cur.folderID, next.folderID)},
		{"tags", pamSameStrings(cur.tags, next.tags)},
		{"allow_reveal", cur.allowReveal == next.allowReveal},
		{"require_approval", cur.requireApproval == next.requireApproval},
		{"record_session", cur.recordSession == next.recordSession},
		{"require_moderator", cur.requireModerator == next.requireModerator},
		{"dual_control_required", cur.dualControl == next.dualControl},
		{"exclusive_checkout", cur.exclusive == next.exclusive},
		{"break_glass_enabled", cur.breakGlass == next.breakGlass},
		{"renderer", cur.renderer == next.renderer},
		{"rdp_cert_mode", cur.policy.RDPCertMode == next.policy.RDPCertMode},
		{"rdp_cert_fingerprints", pamSameStrings(cur.policy.RDPCertFingerprints, next.policy.RDPCertFingerprints)},
		{"allow_copy", cur.policy.AllowCopy == next.policy.AllowCopy},
		{"allow_paste", cur.policy.AllowPaste == next.policy.AllowPaste},
		{"allow_file_transfer", cur.policy.AllowFileTransfer == next.policy.AllowFileTransfer},
		{"hostname", cur.overlayHost == next.overlayHost},
		{"port", cur.overlayPort == next.overlayPort},
	} {
		if !f.same {
			return f.name
		}
	}
	// Asked of both: leaving a setting out removes it.
	keys := make([]string, 0, len(cur.settings)+len(next.settings))
	for key := range cur.settings {
		keys = append(keys, key)
	}
	for key := range next.settings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !pamEditorSettings[key] && !pamSameSetting(cur.settings[key], next.settings[key]) {
			return "settings." + key
		}
	}
	return ""
}

// writePamPolicyRefusal answers an editor whose save would change field.
func writePamPolicyRefusal(c *gin.Context, field string) {
	c.JSON(http.StatusForbidden, gin.H{"error": "only an administrator can change " + field + " on an entry",
		"code": "entry_policy_admin_only", "field": field})
}

const pamGatewayPrefix = "gateway-"

// pamGatewayHost is the RDP gateway the settings name, or "".
func pamGatewayHost(settings map[string]interface{}) string {
	host, _ := settings["gateway-hostname"].(string)
	return host
}

func dropPamGatewayParams(params map[string]string) {
	for k := range params {
		if strings.HasPrefix(k, pamGatewayPrefix) {
			delete(params, k)
		}
	}
}

// pamSameSetting reports whether a save leaves a setting as it was. Absent and
// empty are the same: neither sets anything.
func pamSameSetting(cur, next interface{}) bool {
	blank := func(v interface{}) bool { return v == nil || v == "" }
	return (blank(cur) && blank(next)) || reflect.DeepEqual(cur, next)
}

// pamSettingsRefusal judges the settings an entry is saved with against cur,
// the ones it holds. A value the entry already holds passes: a launch drops
// what may not be applied, and the entry can still be saved.
func pamSettingsRefusal(next, cur map[string]interface{}, overlay bool) *pamLaunchFailure {
	for key, v := range next {
		if v == nil || v == "" || reflect.DeepEqual(cur[key], v) {
			continue
		}
		switch {
		case pamReservedGuacParams[key] || pamRecordingExcludeParams[key]:
			return &pamLaunchFailure{http.StatusBadRequest, "setting_not_allowed",
				"the setting " + key + " is not allowed on an entry"}
		case overlay && strings.HasPrefix(key, pamGatewayPrefix):
			return &pamLaunchFailure{http.StatusBadRequest, "gateway_on_overlay",
				"an entry on the OpenZiti overlay cannot use an RDP gateway"}
		}
	}
	return nil
}

// pamStoredCredential is what an entry holds that a launch would send to its
// target, before and after a save.
type pamStoredCredential struct {
	host              string
	port              int
	origin            string // the URL's, as pamURLOrigin reads it
	username, domain  string // the account; an SSH entry without one signs in as root
	secretID          string // the entry's own vault secret
	credentialEntryID string // the linked credential entry, which wins over it
}

// pamURLOrigin is the scheme, host and port a URL sends a person to. One that
// cannot be read as those, or that a browser might read differently, is its
// own origin, so that any change to it counts.
func pamURLOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || strings.Contains(raw, `\`) {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	defaultPort := map[string]string{"http": ":80", "https": ":443"}[scheme]
	if defaultPort == "" || strings.IndexFunc(u.Host, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		return raw
	}
	return scheme + "://" + strings.TrimSuffix(strings.ToLower(u.Host), defaultPort)
}

// pamEditorRetargetRefusal keeps an editor who is not an administrator from
// sending a stored credential to another machine or account. cur is the entry as stored,
// next what the save would leave, newSecret whether the request brings one and
// rotated whether a rotation policy keeps writing the target's password into
// the entry's own secret, which would undo a new one. The protocol is the
// entry type's, which never changes.
func pamEditorRetargetRefusal(cur, next pamStoredCredential, newSecret, rotated bool) *pamLaunchFailure {
	// Linking first and moving later must not get around the rule below, nor
	// moving first and linking later.
	if next.credentialEntryID != "" && next.credentialEntryID != cur.credentialEntryID {
		return &pamLaunchFailure{http.StatusForbidden, "credential_link_admin_only",
			"only an administrator can link an entry to a credential entry"}
	}
	// Taking the URL away sends nobody anywhere; putting another one back later
	// is a change of origin from none.
	if next.host == cur.host && next.port == cur.port && (next.origin == cur.origin || next.origin == "") &&
		next.username == cur.username && next.domain == cur.domain {
		return nil
	}
	if next.credentialEntryID != "" || (cur.secretID != "" && !newSecret) {
		return &pamLaunchFailure{http.StatusForbidden, "target_change_needs_credential",
			"this entry keeps a stored credential: send a new one in the same save to change its hostname, port, URL origin, username or domain, or ask an administrator"}
	}
	if cur.secretID != "" && rotated {
		return &pamLaunchFailure{http.StatusForbidden, "target_change_rotated_credential",
			"this entry's secret is rotated: only an administrator can change its hostname, port, URL origin, username or domain"}
	}
	return nil
}
