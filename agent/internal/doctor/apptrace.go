package doctor

import (
	"errors"
	"fmt"
	"io"
	"slices"
)

// The path from this device to one application's overlay service, asked with
// the device's own identity: identity, controller, service, dial policy,
// terminator, and then the connection itself, which is what proves a router
// and the target. It runs only when an application is named, and is not part of
// the bundle and its ten checks.

// The steps of an AppTrace, in the order a connection needs them.
const (
	AppStepIdentity   = "identity"
	AppStepController = "controller"
	AppStepService    = "service"
	AppStepPolicy     = "policy"
	AppStepTerminator = "terminator"
	AppStepConnect    = "connect"
)

// ErrIdentityProtected is what an AppOverlay opener returns when this process
// may not read the device's identity.
var ErrIdentityProtected = errors.New("the device identity is readable only by the agent service")

// ErrNoRouter is in the error of an AppOverlay's Dial that failed before any
// router was reached.
var ErrNoRouter = errors.New("no router could be reached")

// AppOverlay is the overlay as this device's identity sees it.
type AppOverlay interface {
	Authenticate() error
	// Service reports whether the identity sees the service, and with which
	// permissions.
	Service(name string) (permissions []string, found bool, err error)
	Terminators(name string) (int, error)
	Dial(name string) error
	Close()
}

// AppStep is one step's answer. A step after a failing one is skipped.
type AppStep struct {
	ID     string      `json:"id"`
	Status CheckStatus `json:"status"`
	Code   string      `json:"code,omitempty"`
	Detail string      `json:"detail,omitempty"`
}

// AppTrace is the path to one service.
type AppTrace struct {
	Service string    `json:"service"`
	Steps   []AppStep `json:"steps"`
}

// Failed reports whether a step failed or could not be made: a path that was
// not walked to the end is not a working one.
func (t AppTrace) Failed() bool {
	return slices.ContainsFunc(t.Steps, func(s AppStep) bool { return s.Status != StatusPass })
}

// TraceApp walks the path to service. open loads the device's identity.
func TraceApp(service string, open func() (AppOverlay, error)) AppTrace {
	t := AppTrace{Service: service}
	var o AppOverlay
	step := func(id string, fn func() (code string, err error)) {
		s := AppStep{ID: id, Status: StatusPass}
		switch {
		case len(t.Steps) > 0 && t.Steps[len(t.Steps)-1].Status != StatusPass:
			s.Status = StatusSkipped
		default:
			if code, err := fn(); code != "" {
				s.Status, s.Code = StatusFail, code
				if err != nil {
					s.Detail = clip(err.Error())
				}
			}
		}
		t.Steps = append(t.Steps, s)
	}

	step(AppStepIdentity, func() (string, error) {
		var err error
		o, err = open()
		switch {
		case errors.Is(err, ErrIdentityProtected):
			return "APP_IDENTITY_PROTECTED", err
		case err != nil:
			return "APP_IDENTITY_UNUSABLE", err
		}
		return "", nil
	})
	if o != nil {
		defer o.Close()
	}
	step(AppStepController, func() (string, error) {
		if err := o.Authenticate(); err != nil {
			return "APP_CONTROLLER_REFUSED", err
		}
		return "", nil
	})
	var permissions []string
	step(AppStepService, func() (string, error) {
		p, found, err := o.Service(service)
		switch {
		case err != nil:
			return "APP_SERVICE_UNREAD", err
		case !found:
			return "APP_SERVICE_INVISIBLE", nil
		}
		permissions = p
		return "", nil
	})
	step(AppStepPolicy, func() (string, error) {
		if !slices.Contains(permissions, "Dial") {
			return "APP_DIAL_NOT_ALLOWED", nil
		}
		return "", nil
	})
	step(AppStepTerminator, func() (string, error) {
		n, err := o.Terminators(service)
		switch {
		case err != nil:
			return "APP_TERMINATOR_UNREAD", err
		case n == 0:
			return "APP_NO_TERMINATOR", nil
		}
		return "", nil
	})
	step(AppStepConnect, func() (string, error) {
		err := o.Dial(service)
		switch {
		case errors.Is(err, ErrNoRouter):
			return "APP_NO_ROUTER", err
		case err != nil:
			return "APP_CONNECT_FAILED", err
		}
		return "", nil
	})
	return t
}

type appText struct {
	heading, healthy, problem, action string
	steps                             map[string]string
	codes                             map[string][2]string
}

var appTexts = map[Lang]appText{
	LangEN: {
		heading: "Path to %s", problem: "Problem", action: "What to do",
		healthy: "The connection opened. Whether the application behind it answers is not checked.",
		steps: map[string]string{
			AppStepIdentity: "Device identity", AppStepController: "Controller", AppStepService: "Service visible",
			AppStepPolicy: "Allowed to connect", AppStepTerminator: "Service is served", AppStepConnect: "Connection opens",
		},
		codes: map[string][2]string{
			"APP_IDENTITY_PROTECTED": {"Only the agent service may read this device's identity.", "Run the command as an administrator."},
			"APP_IDENTITY_UNUSABLE":  {"This device has no usable network identity.", "Enrol the device again."},
			"APP_CONTROLLER_REFUSED": {"The controller cannot be reached or refused this identity.", "Check the network, then ask your administrator to check the device."},
			"APP_SERVICE_UNREAD":     {"The list of services could not be read.", "Try again."},
			"APP_SERVICE_INVISIBLE":  {"This device does not see the service: it does not exist, or nothing grants it to you.", "Ask your administrator for access."},
			"APP_DIAL_NOT_ALLOWED":   {"This device sees the service but may not connect to it.", "Ask your administrator for access."},
			"APP_TERMINATOR_UNREAD":  {"Whether anything serves the service could not be read.", "Try again."},
			"APP_NO_TERMINATOR":      {"Nothing is serving the service.", "Ask your administrator to check the router in the application's network."},
			"APP_NO_ROUTER":          {"No router could be reached from this device.", "Check the network and its firewall, then ask your administrator to check the routers."},
			"APP_CONNECT_FAILED":     {"A router was reached, but the connection was refused or the target did not answer it.", "Ask your administrator to check the application, its router and this device's compliance."},
		},
	},
	LangTR: {
		heading: "%s yolu", problem: "Sorun", action: "Yapılacak",
		healthy: "Bağlantı açıldı. Arkasındaki uygulamanın yanıt verip vermediği kontrol edilmez.",
		steps: map[string]string{
			AppStepIdentity: "Cihaz kimliği", AppStepController: "Denetleyici", AppStepService: "Servis görünüyor",
			AppStepPolicy: "Bağlanma izni", AppStepTerminator: "Servis sunuluyor", AppStepConnect: "Bağlantı açılıyor",
		},
		codes: map[string][2]string{
			"APP_IDENTITY_PROTECTED": {"Bu cihazın kimliğini yalnızca ajan servisi okuyabilir.", "Komutu yönetici olarak çalıştırın."},
			"APP_IDENTITY_UNUSABLE":  {"Bu cihazın kullanılabilir bir ağ kimliği yok.", "Cihazı yeniden kaydedin."},
			"APP_CONTROLLER_REFUSED": {"Denetleyiciye ulaşılamıyor veya bu kimliği reddetti.", "Ağı kontrol edin, sonra yöneticinizden cihazı kontrol etmesini isteyin."},
			"APP_SERVICE_UNREAD":     {"Servis listesi okunamadı.", "Yeniden deneyin."},
			"APP_SERVICE_INVISIBLE":  {"Bu cihaz servisi görmüyor: servis yok veya size izin verilmemiş.", "Yöneticinizden erişim isteyin."},
			"APP_DIAL_NOT_ALLOWED":   {"Bu cihaz servisi görüyor ama bağlanamaz.", "Yöneticinizden erişim isteyin."},
			"APP_TERMINATOR_UNREAD":  {"Servisi sunan olup olmadığı okunamadı.", "Yeniden deneyin."},
			"APP_NO_TERMINATOR":      {"Servisi sunan yok.", "Yöneticinizden uygulamanın ağındaki yönlendiriciyi kontrol etmesini isteyin."},
			"APP_NO_ROUTER":          {"Bu cihazdan hiçbir yönlendiriciye ulaşılamadı.", "Ağı ve güvenlik duvarını kontrol edin, sonra yöneticinizden yönlendiricileri kontrol etmesini isteyin."},
			"APP_CONNECT_FAILED":     {"Bir yönlendiriciye ulaşıldı, ancak bağlantı reddedildi veya hedef yanıt vermedi.", "Yöneticinizden uygulamayı, yönlendiricisini ve bu cihazın uyumluluğunu kontrol etmesini isteyin."},
		},
	},
}

// RenderApp writes the trace as text, with what to do at the first failure.
func RenderApp(w io.Writer, t AppTrace, l Lang) {
	txt, ok := appTexts[l]
	if !ok {
		txt = appTexts[LangEN]
	}
	fmt.Fprintf(w, txt.heading+"\n", t.Service)
	for _, s := range t.Steps {
		mark := "✓"
		switch s.Status {
		case StatusFail:
			mark = "✗"
		case StatusSkipped:
			mark = "–"
		}
		fmt.Fprintf(w, "  %s %-22s %s\n", mark, txt.steps[s.ID], s.Code)
	}
	fmt.Fprintln(w)
	for _, s := range t.Steps {
		if s.Status == StatusFail {
			fmt.Fprintf(w, "%s: %s\n%s: %s\n", txt.problem, txt.codes[s.Code][0], txt.action, txt.codes[s.Code][1])
		}
	}
	if !t.Failed() {
		fmt.Fprintln(w, txt.healthy)
	}
}
