//go:build !windows

package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func publisherPEM(t *testing.T, name string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Root installs what the publisher signed, so an agent.json that the service's
// own account can rewrite must not name the publisher or bring back an older
// release. One that only this process or root could have written still does.
func TestUpdateTrustFollowsWhoCouldHaveWrittenTheConfig(t *testing.T) {
	old := updatePublisherFile
	t.Cleanup(func() { updatePublisherFile = old })
	etc := t.TempDir()
	require.NoError(t, os.Chmod(etc, 0o755))
	updatePublisherFile = filepath.Join(etc, "update-publisher.pem")
	inConfig, inFile := publisherPEM(t, "Named in agent.json"), publisherPEM(t, "Named by the administrator")

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	cfg := &AgentConfig{ServerURL: "https://openidx.test", AgentID: "a1", AuthToken: "tok", UpdateTrustedCertPEM: inConfig}
	require.NoError(t, cfg.Save(dir))

	trust, obeyed, err := UpdateTrust(cfg, dir)
	require.NoError(t, err)
	require.True(t, obeyed)
	require.Contains(t, trust.Describe(), "Named in agent.json")

	makeForeign := map[string]func(){
		"a directory others can write": func() { require.NoError(t, os.Chmod(dir, 0o777)) },
	}
	if os.Geteuid() == 0 { // only root can give a file away; CI's root lane and packages run so
		makeForeign["a directory of another account"] = func() { require.NoError(t, os.Chown(dir, 12345, 12345)) }
		makeForeign["a file of another account"] = func() { require.NoError(t, os.Chown(ConfigPath(dir), 12345, 12345)) }
	}
	for name, change := range makeForeign {
		t.Run(name, func(t *testing.T) {
			change()
			defer func() {
				require.NoError(t, os.Chmod(dir, 0o700))
				if os.Geteuid() == 0 {
					require.NoError(t, os.Chown(dir, 0, 0))
					require.NoError(t, os.Chown(ConfigPath(dir), 0, 0))
				}
			}()
			_, obeyed, err := UpdateTrust(cfg, dir)
			require.False(t, obeyed)
			require.ErrorContains(t, err, updatePublisherFile, "the refusal says where the certificate goes")

			trust, obeyed, err := UpdateTrust(&AgentConfig{}, dir)
			require.NoError(t, err, "without a certificate the built-in publisher still updates")
			require.False(t, obeyed)
			require.False(t, trust.Empty())

			require.NoError(t, os.WriteFile(updatePublisherFile, []byte(inFile), 0o644))
			defer os.Remove(updatePublisherFile)
			trust, obeyed, err = UpdateTrust(cfg, dir)
			require.NoError(t, err)
			require.False(t, obeyed)
			require.Contains(t, trust.Describe(), "Named by the administrator")
			require.NotContains(t, trust.Describe(), "Named in agent.json")
		})
	}

	require.NoError(t, os.WriteFile(updatePublisherFile, []byte(inFile), 0o644))
	require.NoError(t, os.Chmod(updatePublisherFile, 0o666))
	_, _, err = UpdateTrust(cfg, dir)
	require.Error(t, err, "a certificate file anyone can write names nobody")
}

func TestOwnedBy(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(f, nil, 0o600))
	require.NoError(t, ownedBy(f, os.Geteuid()))
	if os.Geteuid() != 0 {
		require.ErrorContains(t, ownedBy(f, os.Geteuid()+1), "another account")
	}
	require.NoError(t, ownedBy(f+"-absent", 0))
}
