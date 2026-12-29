package access

// Runs scripts/agent-mirror.sh against a fake release on file:// and checks
// that it installs a correctly signed release, the access handler then serves
// it, and it refuses a bad signature or a tampered MSI.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

type fakeRelease struct {
	base, certPath string
	key            *rsa.PrivateKey
}

func newFakeRelease(t *testing.T, tag, version string, msi []byte, sign *rsa.PrivateKey, shaOverride string) fakeRelease {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "fake publisher"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	base := t.TempDir()
	rel := filepath.Join(base, tag)
	_ = os.MkdirAll(rel, 0o755)
	name := "OpenIDX-" + version + ".msi"
	_ = os.WriteFile(filepath.Join(rel, name), msi, 0o644)
	sum := sha256.Sum256(msi)
	m := mirrorManifest{Version: version, URL: "https://github.com/x/y/releases/download/" + tag + "/" + name, SHA256: hex.EncodeToString(sum[:])}
	if shaOverride != "" {
		m.SHA256 = shaOverride
	}
	if sign == nil {
		sign = key
	}
	in, _ := updateManifestSigningInput(&m)
	d := sha256.Sum256(in)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, sign, crypto.SHA256, d[:])
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	raw, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(rel, "latest.json"), raw, 0o644)
	cert := filepath.Join(base, "publisher.cer")
	_ = os.WriteFile(cert, der, 0o644)
	return fakeRelease{base: base, certPath: cert, key: key}
}

func runMirrorScript(t *testing.T, fr fakeRelease, dest, tag string) ([]byte, error) {
	t.Helper()
	for _, bin := range []string{"bash", "curl", "openssl", "jq", "sha256sum"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	cmd := exec.Command("bash", "../../scripts/agent-mirror.sh", tag)
	cmd.Env = append(os.Environ(), "DEST="+dest, "GH_BASE=file://"+fr.base, "CERTS="+fr.certPath)
	return cmd.CombinedOutput()
}

func TestAgentMirrorScriptInstallsAVerifiedRelease(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "agent", "stable", "OpenIDX-2.0.0.msi")); err != nil || string(b) != "the msi" {
		t.Fatalf("msi not installed: %v", err)
	}
	// The handler serves what the script installed.
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(fr.key)})
	t.Setenv("AGENT_MANIFEST_SIGNING_KEY", string(pemKey))
	manifestKeyOnce = sync.Once{}
	t.Cleanup(func() { manifestKeyOnce = sync.Once{}; manifestKey = nil; manifestKeyErr = nil })
	h := &AgentAPIHandler{logger: zap.NewNop(), zm: &ZitiManager{cfg: &config.Config{AgentDownloadsDir: dest, PublicBaseURL: "https://openidx.acme.example"}}}
	if w := serveMirror(h, "stable", "latest.json"); w.Code != http.StatusOK {
		t.Fatalf("served %d: %s", w.Code, w.Body)
	}
}

func TestAgentMirrorScriptBetaTagGoesToBeta(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.1.0-beta.1", "2.1.0-beta.1", []byte("beta msi"), nil, "")
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.1.0-beta.1"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dest, "agent", "beta", "latest.json")); err != nil {
		t.Fatal(err)
	}
}

func TestAgentMirrorScriptRefusesAWrongSigner(t *testing.T) {
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), other, "")
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
		t.Fatalf("a manifest signed by another key was mirrored:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dest, "agent")); err == nil {
		t.Fatal("something was installed")
	}
}

func TestAgentMirrorScriptRefusesATamperedMSI(t *testing.T) {
	sum := sha256.Sum256([]byte("a different msi"))
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, hex.EncodeToString(sum[:]))
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
		t.Fatalf("an MSI not matching the signed sha256 was mirrored:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dest, "agent", "stable", "latest.json")); err == nil {
		t.Fatal("latest.json installed")
	}
}

// publishSums adds the release's checksum files, listing the MSI as msi.
func (fr fakeRelease) publishSums(t *testing.T, tag, name string, msi []byte) {
	t.Helper()
	sum := sha256.Sum256(msi)
	for file, body := range map[string]string{
		"SHA256SUMS":     hex.EncodeToString(sum[:]) + "  " + name + "\n",
		"SHA256SUMS.sig": "sig\n",
		"SHA256SUMS.pem": "pem\n",
	} {
		if err := os.WriteFile(filepath.Join(fr.base, tag, file), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentMirrorScriptCarriesTheReleaseChecksums(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
	fr.publishSums(t, "agent-v2.0.0", "OpenIDX-2.0.0.msi", []byte("the msi"))
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	h := &AgentAPIHandler{logger: zap.NewNop(), zm: &ZitiManager{cfg: &config.Config{AgentDownloadsDir: dest}}}
	for _, f := range []string{"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.pem"} {
		if w := serveMirror(h, "stable", f); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%s served %d: %s", f, w.Code, w.Body)
		}
	}
	if w := serveMirror(h, "stable", "SHA256SUMS.bak"); w.Code != http.StatusNotFound {
		t.Fatalf("an unlisted name served %d", w.Code)
	}

	// The next release has none: the older ones must not stay beside it.
	next := newFakeRelease(t, "agent-v2.0.1", "2.0.1", []byte("next msi"), nil, "")
	if out, err := runMirrorScript(t, next, dest, "agent-v2.0.1"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	if w := serveMirror(h, "stable", "SHA256SUMS"); w.Code != http.StatusNotFound {
		t.Fatalf("stale SHA256SUMS served %d", w.Code)
	}
}

func TestAgentMirrorScriptRefusesChecksumsForAnotherMSI(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
	fr.publishSums(t, "agent-v2.0.0", "OpenIDX-2.0.0.msi", []byte("a different msi"))
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
		t.Fatalf("mirrored although SHA256SUMS names another MSI:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dest, "agent")); err == nil {
		t.Fatal("something was installed")
	}
}

// publishLinux adds the Linux packages and their manifests, signed by the
// release's key, for the targets named.
func (fr fakeRelease) publishLinux(t *testing.T, tag, version string, targets map[string]string) {
	t.Helper()
	for target, name := range targets {
		body := []byte(name)
		if err := os.WriteFile(filepath.Join(fr.base, tag, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		m := mirrorManifest{Version: version, URL: "https://github.com/x/y/releases/download/" + tag + "/" + name,
			SHA256: hex.EncodeToString(sum[:])}
		in, _ := updateManifestSigningInput(&m)
		d := sha256.Sum256(in)
		sig, _ := rsa.SignPKCS1v15(rand.Reader, fr.key, crypto.SHA256, d[:])
		m.Signature = base64.StdEncoding.EncodeToString(sig)
		raw, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(fr.base, tag, "latest-linux-"+target+".json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

var fakeLinuxPackages = map[string]string{
	"amd64-deb": "openidx-agent_2.0.0_amd64.deb",
	"arm64-deb": "openidx-agent_2.0.0_arm64.deb",
	"amd64-rpm": "openidx-agent-2.0.0-1.x86_64.rpm",
	"arm64-rpm": "openidx-agent-2.0.0-1.aarch64.rpm",
}

func TestAgentMirrorScriptCarriesTheLinuxPackages(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
	fr.publishLinux(t, "agent-v2.0.0", "2.0.0", fakeLinuxPackages)
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(fr.key)})
	t.Setenv("AGENT_MANIFEST_SIGNING_KEY", string(pemKey))
	manifestKeyOnce = sync.Once{}
	t.Cleanup(func() { manifestKeyOnce = sync.Once{}; manifestKey = nil; manifestKeyErr = nil })
	h := &AgentAPIHandler{logger: zap.NewNop(), zm: &ZitiManager{cfg: &config.Config{AgentDownloadsDir: dest, PublicBaseURL: "https://openidx.acme.example"}}}
	for target, name := range fakeLinuxPackages {
		w := serveMirror(h, "stable", "latest-linux-"+target+".json")
		var m mirrorManifest
		if err := json.Unmarshal(w.Body.Bytes(), &m); w.Code != http.StatusOK || err != nil {
			t.Fatalf("%s manifest: %d %s", target, w.Code, w.Body)
		}
		if m.URL != "https://openidx.acme.example/downloads/agent/stable/"+name || m.SignatureV2 == "" {
			t.Errorf("%s: not re-signed for the box: %+v", target, m)
		}
		if w := serveMirror(h, "stable", name); w.Code != http.StatusOK || w.Body.String() != name {
			t.Errorf("%s: package served %d %q", target, w.Code, w.Body)
		}
	}
	for _, f := range []string{"latest-linux-386-deb.json", "openidx-agent_1.0.0_amd64.deb"} {
		if w := serveMirror(h, "stable", f); w.Code != http.StatusNotFound {
			t.Errorf("%s served %d", f, w.Code)
		}
	}

	// A release without Linux manifests leaves none of the older ones.
	next := newFakeRelease(t, "agent-v2.0.1", "2.0.1", []byte("next msi"), nil, "")
	if out, err := runMirrorScript(t, next, dest, "agent-v2.0.1"); err != nil {
		t.Fatalf("mirror failed: %v\n%s", err, out)
	}
	if w := serveMirror(h, "stable", "latest-linux-amd64-deb.json"); w.Code != http.StatusNotFound {
		t.Errorf("stale Linux manifest served %d", w.Code)
	}
}

func TestAgentMirrorScriptRefusesBadLinuxManifests(t *testing.T) {
	swapped := map[string]string{}
	for k, v := range fakeLinuxPackages {
		swapped[k] = v
	}
	swapped["amd64-deb"] = fakeLinuxPackages["arm64-deb"]
	for name, targets := range map[string]map[string]string{
		"a manifest naming another architecture": swapped,
		"only some of the manifests":             {"amd64-deb": fakeLinuxPackages["amd64-deb"]},
	} {
		fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
		fr.publishLinux(t, "agent-v2.0.0", "2.0.0", targets)
		dest := t.TempDir()
		if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
			t.Errorf("%s was mirrored:\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(dest, "agent")); err == nil {
			t.Errorf("%s: something was installed", name)
		}
	}
}

// A Linux manifest is held to the MSI's rules: the release's signer, and the
// digest it signed.
func TestAgentMirrorScriptRefusesUnverifiedLinuxPackages(t *testing.T) {
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, spoil := range map[string]func(fr fakeRelease){
		"another signer": func(fr fakeRelease) {
			fr.key = other
			fr.publishLinux(t, "agent-v2.0.0", "2.0.0", map[string]string{"amd64-deb": fakeLinuxPackages["amd64-deb"]})
		},
		"a tampered package": func(fr fakeRelease) {
			if err := os.WriteFile(filepath.Join(fr.base, "agent-v2.0.0", fakeLinuxPackages["arm64-rpm"]), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"another version": func(fr fakeRelease) {
			fr.publishLinux(t, "agent-v2.0.0", "1.9.0", map[string]string{"amd64-rpm": fakeLinuxPackages["amd64-rpm"]})
		},
	} {
		fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
		fr.publishLinux(t, "agent-v2.0.0", "2.0.0", fakeLinuxPackages)
		spoil(fr)
		dest := t.TempDir()
		if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
			t.Errorf("%s was mirrored:\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(dest, "agent")); err == nil {
			t.Errorf("%s: something was installed", name)
		}
	}
}

// A failed download is not a release without Linux manifests: mirroring it as
// one would remove those already served.
func TestAgentMirrorScriptStopsWhenALinuxManifestCannotBeFetched(t *testing.T) {
	fr := newFakeRelease(t, "agent-v2.0.0", "2.0.0", []byte("the msi"), nil, "")
	real, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	bin := t.TempDir()
	wrapper := "#!/bin/sh\ncase \"$*\" in *latest-linux-*) printf 503; exit 22 ;; esac\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dest := t.TempDir()
	if out, err := runMirrorScript(t, fr, dest, "agent-v2.0.0"); err == nil {
		t.Fatalf("mirrored without the Linux manifests:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dest, "agent")); err == nil {
		t.Error("something was installed")
	}
}
