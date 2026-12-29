// Package devicestate is the one definition of what a device may do, and of
// the words for it, for the shells written in Go: the tray and
// `openidx-agent status`. The words are the ones the companion app's banner
// (client/lib/ui/widgets/device_state_banner.dart) and the client access
// design use: not enrolled, waiting for approval, enrolled, trusted, revoked,
// plus the states that are none of those five.
package devicestate

import "github.com/openidx/openidx/agent/internal/ipc"

// State is one device state.
type State string

// The states. Their values are keys, not words; see Word.
const (
	NotEnrolled State = "not_enrolled"
	Pending     State = "pending"
	Enrolled    State = "enrolled"
	Trusted     State = "trusted"
	Revoked     State = "revoked"
	// Suspended: an administrator or the server's grace period paused it.
	Suspended State = "suspended"
	// CredentialInvalid: the server refuses this device's credential.
	CredentialInvalid State = "credential_invalid"
	// Unknown: the server could not be asked, or did not say.
	Unknown State = "unknown"
)

// All lists every state.
var All = []State{NotEnrolled, Pending, Enrolled, Trusted, Revoked, Suspended, CredentialInvalid, Unknown}

// FromServer maps the server's enrollment_status, or the control API's state
// (which adds not_enrolled and credential_invalid to it), and the device
// trust flag to a State. Anything it does not know is Unknown, never a guess.
func FromServer(status string, trusted bool) State {
	switch status {
	case "active":
		if trusted {
			return Trusted
		}
		return Enrolled
	case "pending":
		return Pending
	case "suspended":
		return Suspended
	case "revoked":
		return Revoked
	case "credential_invalid":
		return CredentialInvalid
	case "not_enrolled":
		return NotEnrolled
	}
	return Unknown
}

// FromService maps the service's answer over the pipe to a State. A refusal
// is a fact whatever the last config said, and a "block" policy is a
// suspended device even from a status that names no enrollment state.
func FromService(st *ipc.Status) State {
	switch {
	case st == nil:
		return Unknown
	case st.Revoked:
		return Revoked
	case !st.Enrolled:
		return NotEnrolled
	case st.AuthInvalid:
		return CredentialInvalid
	case st.EnforcementPolicy == "block":
		return Suspended
	}
	return FromServer(st.EnrollmentStatus, st.DeviceTrusted)
}

// Text is a state in one language: the word every shell uses for it, and what
// changes it ("" when nothing needs to).
type Text struct{ Word, Next string }

// catalogue holds every state in every language (see devicestate_test).
var catalogue = map[string]map[State]Text{
	"en": {
		NotEnrolled:       {"Not enrolled", "Enroll it with the link or code from the OpenIDX console."},
		Pending:           {"Waiting for approval", "An administrator has to approve this device before it can reach anything."},
		Enrolled:          {"Enrolled", "This device has not yet earned device trust."},
		Trusted:           {"Trusted", ""},
		Revoked:           {"Revoked", "An administrator removed this device's access. Ask them to reinstate it."},
		Suspended:         {"On hold", "Access from this device is paused. Contact your administrator."},
		CredentialInvalid: {"Not accepted", "The server no longer accepts this device's credential. Enroll it again."},
		Unknown:           {"Cannot check with the server", "Try again when the device is online."},
	},
	"tr": {
		NotEnrolled:       {"Kayıtlı değil", "OpenIDX konsolundaki bağlantı ya da kodla kaydedin."},
		Pending:           {"Onay bekliyor", "Bu cihazın bir yere erişebilmesi için önce bir yöneticinin onaylaması gerekiyor."},
		Enrolled:          {"Kayıtlı", "Bu cihaz henüz cihaz güveni kazanmadı."},
		Trusted:           {"Güvenilir", ""},
		Revoked:           {"İptal edildi", "Bir yönetici bu cihazın erişimini kaldırdı. Yeniden etkinleştirmesini isteyin."},
		Suspended:         {"Askıda", "Bu cihazdan erişim duraklatıldı. Yöneticinize başvurun."},
		CredentialInvalid: {"Kabul edilmiyor", "Sunucu bu cihazın kimlik bilgisini artık kabul etmiyor. Yeniden kaydedin."},
		Unknown:           {"Sunucuyla denetlenemiyor", "Cihaz çevrimiçi olduğunda yeniden deneyin."},
	},
}

// In is s in lang: "tr", and English for anything else.
func (s State) In(lang string) Text {
	table, ok := catalogue[lang]
	if !ok {
		table = catalogue["en"]
	}
	if t, ok := table[s]; ok {
		return t
	}
	return table[Unknown]
}
