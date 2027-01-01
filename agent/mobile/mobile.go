// Package mobile is the gomobile-bind surface for the OpenIDX engine.
//
// It exposes package-level functions with gomobile-safe signatures (only
// string/error crossing the boundary; rich data is JSON) that wrap a singleton
// *control.Engine, so the Flutter mobile app drives the SAME engine core as the
// desktop client — critically, the real Go OpenZiti dial (ZitiDial), which the
// prior Swift/Kotlin scaffold in mobile/modules/ziti never finished.
//
// Build the bindings (runs in CI / on a dev box; needs the gomobile tool):
//
//	gomobile bind -target=ios     -o Engine.xcframework ./agent/mobile
//	gomobile bind -target=android -o engine.aar         ./agent/mobile
//
// The Flutter engine plugin (client/plugins/engine, Phase 2b) calls these over a
// platform channel / FFI — the mobile analogue of the desktop control socket.
package mobile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/authstore"
	"github.com/openidx/openidx/agent/internal/control"
	"github.com/openidx/openidx/agent/internal/secretfile"
)

var (
	mu      sync.Mutex
	engine  *control.Engine
	logPath string // <configDir>/control.log, set on Start; read by Logs()
)

// newMobileLogger routes engine/control activity to BOTH stderr (which gomobile
// surfaces as Android logcat "GoLog" / the iOS console) and a control.log file
// in the app sandbox, so the in-app viewer (Logs) and `adb pull` can read it
// without a live logcat session. Replaces the no-op logger the scaffold used —
// which is why the client previously had no control logs at all.
func newMobileLogger(configDir string) *zap.Logger {
	logPath = filepath.Join(configDir, "control.log")
	encCfg := zap.NewProductionEncoderConfig()
	encCfg.EncodeTime = zapcore.ISO8601TimeEncoder
	enc := zapcore.NewConsoleEncoder(encCfg)

	cores := []zapcore.Core{
		zapcore.NewCore(enc, zapcore.AddSync(os.Stderr), zapcore.InfoLevel),
	}
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		cores = append(cores, zapcore.NewCore(enc, zapcore.AddSync(f), zapcore.InfoLevel))
	}
	return zap.New(zapcore.NewTee(cores...))
}

// Logs returns the tail (up to ~64 KiB) of the on-device control log so the app
// can show engine/control activity without adb. Empty when nothing is logged yet.
func Logs() (string, error) {
	mu.Lock()
	p := logPath
	mu.Unlock()
	if p == "" {
		return "", errNotStarted
	}
	f, err := os.Open(p) //nolint:gosec // path is <configDir>/control.log, app-owned
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	const maxTail = 64 * 1024
	if info, err := f.Stat(); err == nil && info.Size() > maxTail {
		if _, err := f.Seek(-maxTail, io.SeekEnd); err != nil {
			return "", err
		}
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// errNotStarted is returned by every call before Start has succeeded.
var errNotStarted = errors.New("openidx engine not started; call Start(configDir) first")

// Start initializes the engine against the app's per-app config directory (the
// mobile OS sandbox documents dir the host passes in). Idempotent — safe to call
// on every app launch; a second call with an already-started engine is a no-op.
//
// keystore is the host's Android Keystore / iOS Keychain wrapper and is
// REQUIRED: everything the engine is about to write into that directory is a
// credential, and there is no signature of this function that omits it. It is
// registered, and proved to actually seal, before the engine is constructed —
// so nothing gets written in the clear and then sealed afterwards.
func Start(configDir string, keystore Keystore) error {
	mu.Lock()
	defer mu.Unlock()
	if engine != nil {
		return nil
	}
	if err := useKeystore(keystore); err != nil {
		return err
	}
	if err := resealExisting(configDir); err != nil {
		return err
	}
	e, err := control.NewEngine(configDir, newMobileLogger(configDir))
	if err != nil {
		return err
	}
	engine = e
	return nil
}

// resealExisting rewrites the credentials an earlier build left in the clear.
//
// Registering a keystore protects what is written NEXT, and on an upgrade the
// file already sitting in the sandbox is the one holding the 30-day refresh
// token. Waiting for the next token refresh to rewrite it would make this a
// control that arrives on a timer nobody is watching — which is the shape of
// every defect this program has been fixing.
//
// ziti-identity.json is not here, and that is a gap rather than an omission:
// the OpenZiti SDK writes it and reads it back itself, so sealing it would hand
// the SDK ciphertext. docs/CLIENT-ACCESS-DESIGN.md §4 records it.
func resealExisting(configDir string) error {
	if err := secretfile.Reseal(authstore.Path(configDir), secretfile.Write); err != nil {
		return fmt.Errorf("re-sealing the stored session: %w", err)
	}
	if err := secretfile.Reseal(agent.ConfigPath(configDir), secretfile.WriteShared); err != nil {
		return fmt.Errorf("re-sealing the agent configuration: %w", err)
	}
	return nil
}

func get() (*control.Engine, error) {
	mu.Lock()
	defer mu.Unlock()
	if engine == nil {
		return nil, errNotStarted
	}
	return engine, nil
}

// Status returns the engine status JSON (enrollment + login + ziti state).
func Status() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.Status()
}

// Login runs the engine's PKCE login. NOTE: on mobile the app normally
// authenticates natively (passkey / native login-init) at the Dart layer and
// imports the session; this desktop-style loopback login is exposed for parity
// but is not the primary mobile auth path.
func Login() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.Login()
}

// LoginStart begins the custom-scheme deep-link login (mobile): it returns the
// openidx-mobile OAuth authorize URL for the Dart layer to open in the system
// browser. The server redirects to openidx://oauth-callback?code=…&state=…,
// which the OS routes back to the app; call LoginFinish with that callback URL.
func LoginStart() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.LoginStart()
}

// LoginFinish completes the deep-link login from the callback URL the app
// received (openidx://oauth-callback?code=…&state=…), caches the session, and
// returns the {sub,email,exp} user JSON.
func LoginFinish(callbackURL string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.LoginFinish(callbackURL)
}

// AccessToken returns a valid OAuth access token for the signed-in user
// (refreshing transparently if needed) so the Dart ApiClient can authenticate
// the backend REST journeys against the same session the engine owns. Errors
// with "not authenticated" when no session is present.
func AccessToken() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.AccessToken()
}

// DeviceState asks the server what this device is currently allowed to do —
// pending admin approval, active, suspended or revoked, and whether it has
// earned device trust — and returns it as JSON. Not enrolled, offline and
// revoked are all states with an answer, never errors, because each is
// something the user needs shown.
func DeviceState() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.DeviceState()
}

// Logout clears the stored session.
func Logout() error {
	e, err := get()
	if err != nil {
		return err
	}
	return e.Logout()
}

// SetServer configures the target/enrollment server URL before Enroll. Mobile
// has no seeded config, so the app supplies it (from the enroll code's server,
// a deep-link, or manual entry).
func SetServer(url string) error {
	e, err := get()
	if err != nil {
		return err
	}
	return e.SetServer(url)
}

// Enroll onboards this device with a one-time enrollment code. Call SetServer
// first (mobile has no seeded server config).
func Enroll(code string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.Enroll(code)
}

// RegisterPushDevice redeems the pending push-MFA enrollment ticket left by
// Enroll, using this device's push token, so the enrolled phone becomes a push
// approver in one step (FastPass). deviceToken is the FCM/APNs token the Flutter
// layer obtains; platform is "ios" or "android". Returns a small JSON status
// ({"registered":true,"device_secret":...} or {"registered":false,"reason":...}). Safe to call when
// there is no pending ticket (reports registered=false).
func RegisterPushDevice(deviceToken, platform string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.RegisterPushDevice(deviceToken, platform)
}

// Posture runs the device posture checks and returns the compliance summary JSON.
func Posture() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.Posture()
}

// Doctor diagnoses why this phone cannot connect and returns the report JSON
// (healthy, support_code, items, repairs, can_repair=false). lang is "en" or
// "tr"; empty uses the phone's own language. It looks and changes nothing: an
// app in its sandbox has no repair to make, so there is no fix flag.
func Doctor(lang string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.Doctor(lang, false)
}

// DoctorOnNetwork is Doctor with what the phone's own connectivity report
// says, so the report can tell "no network", "no internet" and "a sign-in
// page" apart. network is the words the platform saw for the active network
// ("connected,internet,validated", "connected,internet,captive_portal"...),
// "offline" with none, or "" when unknown. The platform ran its own check;
// nothing is sent to find out.
func DoctorOnNetwork(lang, network string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.DoctorOnNetwork(lang, network)
}

// PamList returns the PAM entries the user may launch, as a JSON array.
func PamList() (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.PamList()
}

// PamConnect brokers a session for the entry and returns its connect URL.
func PamConnect(entryID string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.PamConnect(entryID)
}

// PamRequest asks for access to an approval-gated entry.
func PamRequest(entryID, reason string) error {
	e, err := get()
	if err != nil {
		return err
	}
	return e.PamRequest(entryID, reason)
}

// ZitiDial opens the OpenZiti service over the overlay (in Go) and returns the
// loopback address the app connects to. This is what makes native overlay access
// real on iOS/Android.
func ZitiDial(service string) (string, error) {
	e, err := get()
	if err != nil {
		return "", err
	}
	return e.ZitiDial(service)
}

// ZitiClose tears down a previously-dialed service bridge.
func ZitiClose(service string) error {
	e, err := get()
	if err != nil {
		return err
	}
	return e.ZitiClose(service)
}
