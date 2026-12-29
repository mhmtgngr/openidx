package agent

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/overlaypipe"
	"github.com/openidx/openidx/agent/internal/transport"
)

// RequestSigner returns the signer for the requests a process makes to the
// server as this device: the key itself where this account may use it, else the
// Windows service, which signs for the programs of the signed-in user.
//
// It never makes a key, and with nothing to sign with it leaves the request
// unsigned: a server that does not ask this device for a signature takes it.
func RequestSigner(configDir, agentID string) transport.RequestSigner {
	return &deviceSigner{configDir: configDir, agentID: agentID}
}

// Variables so tests choose where the key and the service are.
var (
	openExistingDeviceKey = devicekey.Open
	askServiceToSign      = overlaypipe.Sign
)

type deviceSigner struct{ configDir, agentID string }

// SignRequest implements transport.RequestSigner.
func (s *deviceSigner) SignRequest(method, path string, body []byte) (timestamp, signature string, err error) {
	if timestamp, signature, err = s.signHere(method, path, body); err == nil {
		return timestamp, signature, nil
	}
	if timestamp, signature, err = askServiceToSign(method, path, body); err == nil {
		return timestamp, signature, nil
	}
	return "", "", nil
}

// signHere signs with the key this process can open. It opens it each time: a
// signer is made for a single call in places, and a key is a handle to close.
func (s *deviceSigner) signHere(method, path string, body []byte) (timestamp, signature string, err error) {
	key, err := openExistingDeviceKey(s.configDir)
	if err != nil {
		return "", "", err
	}
	defer key.Close()
	return devicekey.Signer{Key: key, AgentID: s.agentID}.SignRequest(method, path, body)
}

const agentRoutes = "/api/v1/access/agent/"

// signedForSession are the requests a program in the signed-in user's session
// makes as this device. Reports, command results and diagnostics are not among
// them, nor is a configuration request that takes the device's fleet commands:
// those are the service's to make.
func signedForSession(method, path string) bool {
	switch rest := strings.TrimPrefix(path, agentRoutes); {
	case rest == path:
		return false
	case rest == "config":
		return method == http.MethodGet
	case rest == "claim":
		return method == http.MethodPost
	default:
		id, action, ok := strings.Cut(strings.TrimPrefix(rest, "remote-support/sessions/"), "/")
		return ok && id != "" && strings.HasPrefix(rest, "remote-support/sessions/") &&
			(method == http.MethodPost && action == "consent" || method == http.MethodGet && action == "ws")
	}
}

// SignForSession signs one request for a program in the signed-in user's
// session. The Windows service offers it on its local pipe.
func (a *Agent) SignForSession(method, path string, body []byte) (timestamp, signature string, err error) {
	if !signedForSession(method, path) {
		return "", "", fmt.Errorf("%s %s is not signed for other programs", method, path)
	}
	s := a.signer.Load()
	if s == nil {
		return "", "", errors.New("this device is not enrolled")
	}
	return s.signHere(method, path, body)
}

// useSigner signs what the agent's client sends from now on. The loaded device
// key signs once there is one, so that a key that fails is an error the log
// shows and not an unsigned request.
func (a *Agent) useSigner() {
	s := &deviceSigner{configDir: a.configDir, agentID: a.config.AgentID}
	a.signer.Store(s)
	if a.deviceKey != nil {
		transport.SetSigner(a.client, devicekey.Signer{Key: a.deviceKey, AgentID: a.config.AgentID})
		return
	}
	transport.SetSigner(a.client, s)
}
