package access

import (
	"net/http"
	"strings"
)

// SECRETS IN AN ENTRY'S FREE-FORM SETTINGS.
//
// The settings column holds whatever an entry was saved or imported with:
// guacd parameters such as gateway-password, and an RDM export's own fields.
// A secret among them is stored as sent, so no response carries it, to an
// administrator either: it reads as pamStoredSettingPlaceholder, and a save
// that sends the placeholder back keeps what is stored.

// pamStoredSettingPlaceholder stands for a stored secret setting.
const pamStoredSettingPlaceholder = "__openidx_stored_secret__"

// pamSecretSettingWords mark a setting's name as a secret's, compared without
// case, '-', '_' or spaces: guacd's password, private-key and passphrase (the
// gateway-, sftp- and client- ones with them), its preconnection blob and
// Kerberos cache, and the names free-form fields give such things.
var pamSecretSettingWords = []string{
	"password", "passwd", "passphrase", "privatekey", "clientkey", "apikey",
	"secret", "token", "preconnectionblob", "kerberoscache",
}

// pamSecretSetting reports whether key names a secret. A *-regex names the
// prompt to type at, not what is typed.
func pamSecretSetting(key string) bool {
	k := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(key))
	if strings.HasSuffix(k, "regex") {
		return false
	}
	if strings.HasSuffix(k, "pwd") {
		return true
	}
	for _, w := range pamSecretSettingWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// maskPamSettings replaces every stored secret in settings, at any depth, with
// the placeholder, in place. Empty values and switches hold none.
func maskPamSettings(settings interface{}) {
	switch v := settings.(type) {
	case map[string]interface{}:
		for key, inner := range v {
			if _, flag := inner.(bool); pamSecretSetting(key) && !flag && inner != nil && inner != "" {
				v[key] = pamStoredSettingPlaceholder
				continue
			}
			maskPamSettings(inner)
		}
	case []interface{}:
		for _, inner := range v {
			maskPamSettings(inner)
		}
	}
}

// restorePamSettings puts the stored value back, in place, wherever next
// returns the placeholder for a secret setting cur holds at the same place.
// It refuses a placeholder that stands for nothing, which would otherwise be
// stored, and later typed at the target, as the secret itself.
func restorePamSettings(next, cur interface{}) *pamLaunchFailure {
	switch v := next.(type) {
	case map[string]interface{}:
		stored, _ := cur.(map[string]interface{})
		for key, inner := range v {
			if inner == pamStoredSettingPlaceholder && pamSecretSetting(key) {
				was, ok := stored[key]
				if !ok || was == pamStoredSettingPlaceholder {
					return &pamLaunchFailure{http.StatusBadRequest, "setting_placeholder_unknown",
						"the setting " + key + " holds no stored value to keep: enter the value"}
				}
				v[key] = was
				continue
			}
			if f := restorePamSettings(inner, stored[key]); f != nil {
				return f
			}
		}
	case []interface{}:
		stored, _ := cur.([]interface{})
		for i, inner := range v {
			var was interface{}
			if i < len(stored) {
				was = stored[i]
			}
			if f := restorePamSettings(inner, was); f != nil {
				return f
			}
		}
	}
	return nil
}
