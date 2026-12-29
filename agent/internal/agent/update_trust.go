package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/openidx/openidx/agent/internal/updater"
)

// updatePublisherFile is where an operator who publishes their own builds puts
// the certificate they sign them with, on Linux and macOS. It is outside the
// config directory because that belongs to the service's own account on a
// packaged install, and root must not take from that account whose software to
// install. Empty on Windows, where agent.json itself passes ConfigTrusted.
var updatePublisherFile = defaultUpdatePublisherFile

// UpdateTrust is the publisher whose updates this process may install, and
// whether agent.json in dir is a file this process may take orders from: one
// that no account other than its own, or an administrator, could have written.
//
// Root on a packaged install reads an agent.json that belongs to the service's
// account. It may use the server and the feed named there, since a feed only
// offers what the publisher signed, but not the publisher, and not a downgrade
// (see updater.Target), which would bring back a release with known defects.
func UpdateTrust(cfg *AgentConfig, dir string) (trust updater.Trust, obeyed bool, err error) {
	why := configObeyed(dir)
	if updatePublisherFile != "" {
		pem, err := readOperatorFile(updatePublisherFile)
		if err == nil {
			trust, err = updater.TrustFromPEM(string(pem))
			return trust, why == nil, err
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return updater.Trust{}, false, err
		}
	}
	cert := ""
	if cfg != nil {
		cert = cfg.UpdateTrustedCertPEM
	}
	if cert != "" && why != nil {
		err := fmt.Errorf("not obeying update_trusted_cert: %w", why)
		if updatePublisherFile != "" {
			err = fmt.Errorf("%w. Put the certificate in %s", err, updatePublisherFile)
		}
		return updater.Trust{}, false, err
	}
	trust, err = updater.TrustForConfig(cert)
	return trust, why == nil, err
}

// configObeyed is ConfigTrusted plus, on Unix, the owner of agent.json and of
// its directory: whoever owns either can rewrite the file whatever its mode.
func configObeyed(dir string) error {
	if err := ownedByUs(dir); err != nil {
		return err
	}
	path := ConfigPath(dir)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := ownedByUs(path); err != nil {
		return err
	}
	return ConfigTrusted(dir)
}

func readOperatorFile(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	for _, p := range []string{filepath.Dir(path), path} {
		if err := ownedByUs(p); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(path)
}
