package enrollment

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/openziti/sdk-golang/ziti"
	"github.com/openziti/sdk-golang/ziti/enroll"
	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/secretfile"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/updater"
)

// EnrollResult contains the enrollment outcome.
type EnrollResult struct {
	AgentConfig  *agent.AgentConfig
	ZitiIdentity string // path to ziti identity file, empty if no Ziti
}

// Enroll performs the full enrollment flow: HTTP enrollment + optional Ziti enrollment.
func Enroll(logger *zap.Logger, serverURL, token, configDir string) (*EnrollResult, error) {
	return EnrollWithManifest(logger, serverURL, token, configDir, ResolveManifestURL(configDir, false, ""))
}

// ResolveManifestURL decides which update manifest an enrolment records.
//
// An explicit value wins, even an empty one: that is how an installer turns
// self-update off (msiexec … UPDATE_MANIFEST_URL=""). Without one, a device
// enrolling again keeps the channel it already had, since enrolment rewrites
// agent.json whole and used to drop it. A first enrolment takes the official
// channel this build was stamped with. Before that, a device enrolled from the
// console's link, which passes no URL, never updated itself at all.
func ResolveManifestURL(configDir string, explicit bool, value string) string {
	if explicit {
		return value
	}
	if prev, err := agent.LoadConfig(configDir); err == nil && prev.UpdateManifestURL != "" {
		return prev.UpdateManifestURL
	}
	return updater.DefaultManifestURL
}

// EnrollWithManifest is Enroll plus an optional update_manifest_url persisted to
// config so the service's self-updater is wired at enroll time (e.g. the MSI's
// UPDATE_MANIFEST_URL property). Empty manifestURL keeps auto-update disabled.
func EnrollWithManifest(logger *zap.Logger, serverURL, token, configDir, manifestURL string) (*EnrollResult, error) {
	return EnrollWithOptions(logger, Options{
		ServerURL: serverURL, Token: token, ConfigDir: configDir,
		ManifestURL: manifestURL, ManifestExplicit: true,
	})
}

// EnrollWithOptions is the whole enrolment: the installer settings (tunnel,
// proxy, server CA, log level) land in agent.json, and with KeepToken the
// token is sealed first, so a failed attempt can be finished by the service.
// A 403 agent_revoked deletes a sealed token: the device was revoked and must
// not keep presenting the fleet credential.
func EnrollWithOptions(logger *zap.Logger, o Options) (*EnrollResult, error) {
	serverURL, token, configDir := o.ServerURL, o.Token, o.ConfigDir
	manifestURL := ResolveManifestURL(configDir, o.ManifestExplicit, o.ManifestURL)
	netOpts := transport.NetworkOptions{ProxyURL: o.ProxyURL, CAPEM: o.ServerCA}
	if err := transport.SetNetworkOptions(netOpts); err != nil {
		return nil, fmt.Errorf("network settings: %w", err)
	}
	if o.KeepToken {
		if err := SealToken(configDir, o.sealed()); err != nil {
			return nil, err
		}
	}
	res, err := enrollOnce(logger, serverURL, token, configDir, manifestURL, o)
	if err != nil && errors.Is(err, transport.ErrAgentRevoked) {
		if derr := DeleteSealedToken(configDir); derr != nil {
			logger.Warn("could not delete the sealed enrolment token", zap.Error(derr))
		}
	}
	return res, err
}

func enrollOnce(logger *zap.Logger, serverURL, token, configDir, manifestURL string, o Options) (*EnrollResult, error) {
	// Step 1: HTTP enrollment with server, naming the device key so the
	// server binds the device to it from the start. Without a key (a process
	// that may not make a machine key, a machine with no key store) the
	// enrolment goes ahead and the service offers the key later.
	client := transport.NewClient(serverURL, "", "")
	if key, keyErr := openEnrollDeviceKey(configDir); keyErr == nil {
		if pub, encErr := devicekey.PublicKeyBase64(key); encErr == nil {
			client.SetEnrollmentDeviceKey(pub, key.Kind())
			client.SetSigner(devicekey.Signer{Key: key})
		}
		defer key.Close()
	} else {
		logger.Warn("enrolling without a device key; the service will offer one later", zap.Error(keyErr))
	}
	resp, err := client.Enroll(token)
	if err != nil {
		return nil, fmt.Errorf("server enrollment failed: %w", err)
	}

	logger.Info("Server enrollment successful",
		zap.String("agent_id", resp.AgentID),
		zap.String("device_id", resp.DeviceID))

	// Step 2: Save agent config
	cfg := &agent.AgentConfig{
		ServerURL:         serverURL,
		AgentID:           resp.AgentID,
		DeviceID:          resp.DeviceID,
		AuthToken:         resp.AuthToken,
		EnrolledAt:        time.Now().UTC().Format(time.RFC3339),
		UpdateManifestURL: manifestURL,
		// FastPass: stash the pending push-MFA enrollment ticket so the mobile
		// engine can redeem it with the device's FCM token right after enroll,
		// making this phone a push approver in one step. Cleared once redeemed.
		PushEnrollToken: resp.PushEnrollToken,
		PushEnrollPath:  resp.PushEnrollPath,
		DeviceKeyBound:  resp.DeviceKeyBound,
		ProxyURL:        o.ProxyURL,
		ServerCAPEM:     o.ServerCA,
		LogLevel:        o.LogLevel,
	}
	// Enrolment rewrites agent.json whole; keep a tunnel setting the device
	// already had unless the installer named one.
	if prev, perr := agent.LoadConfig(configDir); perr == nil && prev.Tunnel != nil {
		cfg.Tunnel = prev.Tunnel
	}
	if o.Tunnel != nil {
		if cfg.Tunnel == nil {
			cfg.Tunnel = &agent.TunnelConfig{}
		}
		cfg.Tunnel.Enabled = *o.Tunnel
	}

	// If the server advertises a Ziti overlay service and an identity file is
	// already present on disk (the device enrolled its identity on a prior run),
	// wire the Ziti transport now — even without a fresh JWT. Otherwise a device
	// that already enrolled its identity would keep dialing an empty service.
	identityPath := filepath.Join(configDir, zitiIdentityFile)
	if resp.ZitiService != "" {
		if _, statErr := os.Stat(identityPath); statErr == nil {
			cfg.ZitiIdentityFile = identityPath
			cfg.ZitiServiceName = resp.ZitiService
		}
	}

	if err := cfg.Save(configDir); err != nil {
		return nil, fmt.Errorf("save config: %w", err)
	}

	result := &EnrollResult{AgentConfig: cfg}

	// Step 3: Ziti enrollment (if server provided a Ziti JWT). The JWT is
	// exchanged for a Ziti identity right here — no operator step — and the
	// transport factory picks up ziti-identity.json on the next run. The JWT
	// is on disk only until the exchange succeeds, so a failed one can be
	// retried manually (`ziti edge enroll ziti-enrollment.jwt`). Both files are
	// private from the start: whoever copies the identity can be this device.
	if resp.ZitiJWT != "" {
		jwtPath := filepath.Join(configDir, zitiJWTFile)
		if err := secretfile.WritePrivatePlain(jwtPath, []byte(resp.ZitiJWT)); err != nil {
			logger.Warn("Failed to save Ziti JWT", zap.Error(err))
		} else {
			logger.Info("Ziti enrollment JWT saved", zap.String("path", jwtPath))
			cfg.ZitiIdentityFile = identityPath
			// Persist the base-API service so the Ziti transport dials the right
			// service (defaults to openidx-access when the server didn't say).
			if resp.ZitiService != "" {
				cfg.ZitiServiceName = resp.ZitiService
			} else {
				cfg.ZitiServiceName = "openidx-access"
			}
			if err := cfg.Save(configDir); err != nil {
				logger.Warn("Failed to update config with Ziti identity path", zap.Error(err))
			}
			if err := exchangeZitiJWT(resp.ZitiJWT, identityPath); err != nil {
				// Not fatal: the agent still works over HTTPS, and the saved
				// JWT allows a later retry while it is still valid.
				logger.Warn("Ziti identity enrollment failed; agent will use HTTPS transport",
					zap.Error(err), zap.String("jwt", jwtPath))
			} else {
				logger.Info("Ziti identity enrolled", zap.String("path", identityPath))
				result.ZitiIdentity = identityPath
				if err := secretfile.Remove(jwtPath); err != nil {
					logger.Warn("could not delete the used Ziti enrollment JWT", zap.Error(err))
				}
			}
		}
	}

	logger.Info("Enrollment complete",
		zap.String("config_dir", configDir),
		zap.String("agent_id", cfg.AgentID))

	return result, nil
}

const (
	zitiIdentityFile = "ziti-identity.json"
	zitiJWTFile      = "ziti-enrollment.jwt"
)

// ProtectOverlayKey closes the overlay key and the enrollment JWT an older
// agent, or a program in the user's session, left readable to others, and
// deletes a JWT that has been exchanged. The Windows service calls it before it
// uses the key.
func ProtectOverlayKey(configDir string) error {
	jwtPath := filepath.Join(configDir, zitiJWTFile)
	err := secretfile.MakePrivate(filepath.Join(configDir, zitiIdentityFile))
	if err == nil {
		return secretfile.Remove(jwtPath)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Not exchanged yet: the JWT is what a retry needs.
	if err := secretfile.MakePrivate(jwtPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// exchangeZitiJWT is enrollZitiIdentity; a variable so that a test can stand in
// for the controller.
var exchangeZitiJWT = enrollZitiIdentity

// enrollZitiIdentity exchanges a one-time enrollment JWT for a Ziti identity
// (key + certs) and writes it to identityPath. Mirrors the access-service's
// own SDK enrollment flow.
func enrollZitiIdentity(jwtStr, identityPath string) error {
	claims, jwtToken, err := enroll.ParseToken(jwtStr)
	if err != nil {
		return fmt.Errorf("parse enrollment JWT: %w", err)
	}

	var keyAlg ziti.KeyAlgVar
	if err := keyAlg.Set("EC"); err != nil {
		return fmt.Errorf("set key algorithm: %w", err)
	}

	zitiCfg, err := enroll.Enroll(enroll.EnrollmentFlags{
		Token:     claims,
		JwtToken:  jwtToken,
		JwtString: jwtStr,
		KeyAlg:    keyAlg,
	})
	if err != nil {
		// The SDK enrolls by connecting to the controller address embedded in
		// the JWT (its "iss"). The common failures are the controller being
		// unreachable from this host, or advertising an address whose TLS cert
		// doesn't match the enrollment signer — e.g. a local-dev controller
		// (a *.localtest.me / localhost address, which resolves to 127.0.0.1)
		// reached from a remote agent. Both surface as a signature/verification
		// error. The agent still works over HTTPS; the Ziti overlay just won't
		// be available until the controller advertises a reachable address.
		return fmt.Errorf("enroll identity against controller %q "+
			"(the controller must be reachable from this host and advertise a "+
			"publicly-resolvable address whose cert matches the JWT signer): %w",
			claims.Issuer, err)
	}

	data, err := json.MarshalIndent(zitiCfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	if err := secretfile.WritePrivatePlain(identityPath, data); err != nil {
		return fmt.Errorf("write identity file: %w", err)
	}
	return nil
}

// openEnrollDeviceKey finds or makes the device key at enrolment. A variable
// so tests choose where keys come from.
var openEnrollDeviceKey = devicekey.OpenOrCreate
