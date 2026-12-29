package updater

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain runs the package's tests as on a machine with no package manager,
// whose manifest URL is used as it is: the tests of signatures, digests and
// rings serve latest.json and mean the same on every runner. The platform
// tests set the machine they are about.
func TestMain(m *testing.M) {
	thisPlatform = func() platform { return platform{goos: runtime.GOOS, goarch: runtime.GOARCH} }
	os.Exit(m.Run())
}

// onPlatform makes the package believe it runs on p for the rest of the test.
func onPlatform(t *testing.T, p platform) {
	t.Helper()
	old := thisPlatform
	t.Cleanup(func() { thisPlatform = old })
	thisPlatform = func() platform { return p }
}

var linuxPlatforms = map[platform]string{
	{"linux", "amd64", "deb"}: "openidx-agent_1.2.3.beta.1_amd64.deb",
	{"linux", "arm64", "deb"}: "openidx-agent_1.2.3.beta.1_arm64.deb",
	{"linux", "amd64", "rpm"}: "openidx-agent-1.2.3.beta.1-1.x86_64.rpm",
	{"linux", "arm64", "rpm"}: "openidx-agent-1.2.3.beta.1-1.aarch64.rpm",
}

func TestTheManifestURLOfAPlatform(t *testing.T) {
	const base = "https://github.com/o/r/releases/download/agent-latest/"
	deb := platform{"linux", "amd64", "deb"}
	for _, c := range []struct {
		raw  string
		p    platform
		want string
	}{
		{base + "latest.json", deb, base + "latest-linux-amd64-deb.json"},
		{base + "latest.json", platform{"linux", "arm64", "rpm"}, base + "latest-linux-arm64-rpm.json"},
		{"https://box.example.com/downloads/agent/beta/latest.json?x=1", deb,
			"https://box.example.com/downloads/agent/beta/latest-linux-amd64-deb.json?x=1"},
		// Used as they are.
		{base + "latest.json", platform{"windows", "amd64", ""}, base + "latest.json"},
		{base + "latest.json", platform{"darwin", "arm64", ""}, base + "latest.json"},
		{base + "latest.json", platform{"linux", "amd64", ""}, base + "latest.json"},
		{base + "latest.json", platform{"linux", "386", "deb"}, base + "latest.json"},
		{base + "my-feed.json", deb, base + "my-feed.json"},
		{base + "notlatest.json", deb, base + "notlatest.json"},
		{base + "latest-linux-arm64-deb.json", deb, base + "latest-linux-arm64-deb.json"},
	} {
		if got := manifestURLFor(c.raw, c.p); got != c.want {
			t.Errorf("%s on %+v: got %s, want %s", c.raw, c.p, got, c.want)
		}
	}
	// A pin reads the same manifest under the version's tag.
	got := manifestURLFor(VersionedManifestURL(base+"latest.json", "1.2.3"), deb)
	if want := "https://github.com/o/r/releases/download/agent-v1.2.3/latest-linux-amd64-deb.json"; got != want {
		t.Errorf("pinned: got %s, want %s", got, want)
	}
}

func TestThePackageFormat(t *testing.T) {
	for want, have := range map[string][]string{
		"deb": {"dpkg", "apt-get", "rpm"},
		"rpm": {"rpm", "dnf"},
		"":    {"rpm", "pacman"},
	} {
		got := packageFormat(func(name string) (string, error) {
			for _, h := range have {
				if h == name {
					return "/usr/bin/" + name, nil
				}
			}
			return "", errors.New("not found")
		})
		if got != want {
			t.Errorf("with %v: %q, want %q", have, got, want)
		}
	}
}

// serveManifests answers each path with the manifest given for it.
func serveManifests(t *testing.T, byPath map[string]*Manifest) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, ok := byPath[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(m)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A genuinely signed manifest of another platform, served under this
// platform's name, is refused; this platform's own is not.
func TestAnotherPlatformsManifestIsRefused(t *testing.T) {
	pub := publisher(t)
	artifacts := []string{"OpenIDX-1.2.3.msi", "OpenIDX-1.2.3.pkg", "other-tool_1_amd64.deb"}
	for _, name := range linuxPlatforms {
		artifacts = append(artifacts, name)
	}
	for p, own := range linuxPlatforms {
		served := "/latest-linux-" + p.goarch + "-" + p.format + ".json"
		for _, artifact := range artifacts {
			t.Run(p.goarch+"-"+p.format+"/"+artifact, func(t *testing.T) {
				onPlatform(t, p)
				base := serveManifests(t, map[string]*Manifest{served: pub.signedManifest(t,
					"1.2.3", "https://example.com/dl/"+artifact, strings.Repeat("a", 64))})
				_, err := Fetch(context.Background(), base+"/latest.json", pub.trust())
				switch {
				case artifact == own && err != nil:
					t.Errorf("this platform's package is refused: %v", err)
				case artifact != own && (err == nil || !strings.Contains(err.Error(), "not the agent package")):
					t.Errorf("%s accepted as this platform's package (err %v)", artifact, err)
				}
			})
		}
	}
}

// What the release's script writes is what the agent reads: the producer is
// bash and openssl, the consumer is this package.
func TestTheLinuxReleaseManifestsAreAccepted(t *testing.T) {
	for _, tool := range []string{"bash", "openssl", "sha256sum", "base64"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	pub := publisher(t)
	dir := t.TempDir()
	pkgs, out := filepath.Join(dir, "pkg"), filepath.Join(dir, "dist")
	if err := os.MkdirAll(pkgs, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(p string, b []byte) string {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := write(filepath.Join(dir, "key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(pub.key)}))
	cert := write(filepath.Join(dir, "pub.cer"), pub.cert.Raw)
	for _, name := range linuxPlatforms {
		write(filepath.Join(pkgs, name), []byte(name))
	}
	run := func(k string) ([]byte, error) {
		return exec.Command("bash", "../../../scripts/linux-agent-manifests.sh", "1.2.3-beta.1",
			"agent-v1.2.3-beta.1", "o/r", pkgs, out, k, cert, "90").CombinedOutput()
	}
	if b, err := run(key); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	for p, name := range linuxPlatforms {
		onPlatform(t, p)
		file := "latest-linux-" + p.goarch + "-" + p.format + ".json"
		raw, err := os.ReadFile(filepath.Join(out, file))
		if err != nil {
			t.Fatal(err)
		}
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		base := serveManifests(t, map[string]*Manifest{"/" + file: &m})
		got, err := Fetch(context.Background(), base+"/latest.json", pub.trust())
		if err != nil {
			t.Fatalf("%s is refused: %v", file, err)
		}
		sum := sha256.Sum256([]byte(name))
		if got.URL != "https://github.com/o/r/releases/download/agent-v1.2.3-beta.1/"+name ||
			got.SHA256 != hex.EncodeToString(sum[:]) || got.Version != "1.2.3-beta.1" {
			t.Errorf("%s: %+v", file, got)
		}
		// Agents that are told a version check the first signature.
		if err := verifyPinned(got, pub.trust()); err != nil {
			t.Errorf("%s: first signature: %v", file, err)
		}
		if b, err := exec.Command("bash", "../../../scripts/check-agent-release.sh", "--manifest",
			filepath.Join(out, file), "--version", "1.2.3-beta.1").CombinedOutput(); err != nil {
			if _, perr := exec.LookPath("python3"); perr == nil {
				t.Errorf("the release guard refuses %s: %s", file, b)
			}
		}
	}

	// A key the agent does not pin signs nothing.
	other := write(filepath.Join(dir, "other.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(impostor(t).key)}))
	if b, err := run(other); err == nil {
		t.Errorf("signed with a key that does not match the certificate: %s", b)
	}
	// Nor does a release missing a package.
	if err := os.Remove(filepath.Join(pkgs, linuxPlatforms[platform{"linux", "arm64", "rpm"}])); err != nil {
		t.Fatal(err)
	}
	if b, err := run(key); err == nil {
		t.Errorf("a missing package went unnoticed: %s", b)
	}
}

// A process that may not install a package says the release is there and
// downloads nothing; one that may, installs.
func TestAnUpdateThatNeedsRootIsReportedAvailable(t *testing.T) {
	pub := publisher(t)
	p := platform{"linux", "amd64", "deb"}
	onPlatform(t, p)
	// Nothing serves the artifact: a download would end in "failed".
	base := serveManifests(t, map[string]*Manifest{"/latest-linux-amd64-deb.json": pub.signedManifest(t,
		"1.2.3", "http://127.0.0.1:1/"+linuxPlatforms[p], strings.Repeat("a", 64))})
	old := needsRootFn
	t.Cleanup(func() { needsRootFn = old })

	needsRootFn = func(string) bool { return true }
	res := CheckTarget(context.Background(), nil, base+"/latest.json", "1.0.0", pub.trust())
	if res.State != "available" || res.Version != "1.2.3" || !strings.Contains(res.Error, "update --apply") {
		t.Errorf("unprivileged: %+v", res)
	}
	if res = CheckTarget(context.Background(), nil, base+"/latest.json", "1.2.3", pub.trust()); res.State != "ok" {
		t.Errorf("nothing newer: %+v", res)
	}
	needsRootFn = func(string) bool { return false }
	if res = CheckTarget(context.Background(), nil, base+"/latest.json", "1.0.0", pub.trust()); res.State != "failed" {
		t.Errorf("privileged: the download was not attempted: %+v", res)
	}
}

// Under a name that is not a package manifest's, a Linux package for another
// machine is still refused, and what the feed is free to name is not.
func TestAnotherMachinesPackageIsRefusedUnderAnyName(t *testing.T) {
	pub := publisher(t)
	for _, c := range []struct {
		p        platform
		artifact string
		ok       bool
	}{
		{platform{"darwin", "arm64", ""}, "openidx-agent_1.2.3_arm64.deb", false},
		{platform{"darwin", "arm64", ""}, "openidx-agent-1.2.3-1.aarch64.rpm", false},
		{platform{"darwin", "arm64", ""}, "OpenIDX-1.2.3.pkg", true},
		{platform{"windows", "amd64", ""}, "openidx-agent_1.2.3_amd64.deb", false},
		{platform{"windows", "amd64", ""}, "openidx-agent-1.2.3-1.x86_64.rpm", false},
		{platform{"windows", "amd64", ""}, "OpenIDX-1.2.3.msi", true},
		{platform{"linux", "amd64", "deb"}, "openidx-agent_1.2.3_arm64.deb", false},
		{platform{"linux", "amd64", "deb"}, "openidx-agent-1.2.3-1.x86_64.rpm", false},
		{platform{"linux", "amd64", "deb"}, "openidx-agent_1.2.3_amd64.deb", true},
		{platform{"linux", "amd64", ""}, "openidx-agent_1.2.3_arm64.deb", false},
		{platform{"linux", "amd64", ""}, "openidx-agent_1.2.3_amd64.deb", true},
		{platform{"linux", "amd64", "deb"}, "openidx-agent.AppImage", true},
	} {
		onPlatform(t, c.p)
		base := serveManifests(t, map[string]*Manifest{"/feed.json": pub.signedManifest(t,
			"1.2.3", "https://example.com/dl/"+c.artifact, strings.Repeat("a", 64))})
		_, err := Fetch(context.Background(), base+"/feed.json", pub.trust())
		if c.ok && err != nil {
			t.Errorf("%s on %+v is refused: %v", c.artifact, c.p, err)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), "not the agent package")) {
			t.Errorf("%s accepted on %+v (err %v)", c.artifact, c.p, err)
		}
	}
}
