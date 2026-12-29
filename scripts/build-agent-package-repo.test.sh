#!/usr/bin/env bash
#
# Proves build-agent-package-repo.sh both ways, with real apt and real dnf: a
# repository it built is accepted, and one with a changed package, a changed
# index, another key or an expired Release is refused.
#
# apt and dnf work in private directories under a temporary one, with their own
# configuration: nothing is installed on this machine. dnf installs into an
# --installroot, which needs root. The keys are made here and thrown away.
#
# Needs: apt-utils createrepo-c rpm dnf gnupg python3, and root.
# Usage: sudo bash scripts/build-agent-package-repo.test.sh
set -uo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/scripts/build-agent-package-repo.sh"

# A missing tool fails the test: a skip would pass with nothing proven.
for tool in apt-get apt-ftparchive dpkg-deb createrepo_c rpm rpmbuild rpmsign dnf gpg python3; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool is not installed" >&2; exit 1; }
done
[ "$(id -u)" -eq 0 ] || { echo "FAIL: run as root (dnf --installroot needs it)" >&2; exit 1; }

# dnf is a Python program built for the distribution's interpreter, which is not
# always what python3 points at.
DNF=(dnf)
if ! dnf --version >/dev/null 2>&1; then
  for py in /usr/bin/python3.12 /usr/bin/python3; do
    if "$py" "$(command -v dnf)" --version >/dev/null 2>&1; then
      DNF=("$py" "$(command -v dnf)")
      break
    fi
  done
fi

tmp=$(mktemp -d)
chmod 755 "$tmp"
server=""
cleanup() {
  [ -n "$server" ] && kill "$server" 2>/dev/null
  for home in "$tmp"/gnupg-*; do
    gpgconf --homedir "$home" --kill all >/dev/null 2>&1
  done
  rm -rf "${tmp:?}"
}
trap cleanup EXIT

fails=0
ok() { echo "ok: $1"; }
bad() {
  echo "FAIL: $1" >&2
  [ -f "$tmp/log" ] && tail -15 "$tmp/log" >&2
  fails=$((fails + 1))
}

# ---- fake packages ----------------------------------------------------------
pkgs="$tmp/packages"
mkdir "$pkgs"
for arch in amd64 arm64; do
  mkdir -p "$tmp/deb-$arch/DEBIAN" "$tmp/deb-$arch/usr/share/openidx-test"
  echo "$arch" >"$tmp/deb-$arch/usr/share/openidx-test/arch"
  printf 'Package: openidx-agent\nVersion: 1.2.3\nArchitecture: %s\nMaintainer: test\nDescription: test\n' \
    "$arch" >"$tmp/deb-$arch/DEBIAN/control"
  dpkg-deb --root-owner-group -b "$tmp/deb-$arch" "$pkgs/openidx-agent_1.2.3_$arch.deb" >/dev/null || exit 1
done
cat >"$tmp/agent.spec" <<'SPEC'
Name: openidx-agent
Version: 1.2.3
Release: 1
Summary: test
License: Apache-2.0
%description
test
%install
mkdir -p %{buildroot}/usr/share/openidx-test
echo test > %{buildroot}/usr/share/openidx-test/file
%files
/usr/share/openidx-test/file
SPEC
for arch in x86_64 aarch64; do
  rpmbuild -bb --define "_topdir $tmp/rpmbuild" --target "$arch" "$tmp/agent.spec" >"$tmp/log" 2>&1 ||
    { cat "$tmp/log" >&2; exit 1; }
done
cp "$tmp"/rpmbuild/RPMS/*/*.rpm "$pkgs/"

# ---- throwaway keys ---------------------------------------------------------
# The good key is what an operator should hand to CI: the secret signing subkey
# only, behind a passphrase. The other key is some other publisher's.
pass="throwaway-passphrase"
newhome() { mkdir -m 700 "$tmp/gnupg-$1"; }
g() { local home="$tmp/gnupg-$1"; shift; gpg --homedir "$home" --batch --quiet --pinentry-mode loopback "$@"; }
newhome good
g good --passphrase "$pass" --quick-gen-key 'repo test <repo@example.invalid>' rsa3072 cert 2d 2>/dev/null || exit 1
fpr=$(g good --with-colons --list-keys | awk -F: '$1 == "fpr" { print $10; exit }')
g good --passphrase "$pass" --quick-add-key "$fpr" rsa3072 sign 2d 2>/dev/null || exit 1
subkey_only=$(g good --passphrase "$pass" --armor --export-secret-subkeys "$fpr")
g good --armor --export "$fpr" >"$tmp/good.asc"
newhome other
g other --passphrase '' --quick-gen-key 'other <other@example.invalid>' rsa3072 sign 2d 2>/dev/null || exit 1
g other --armor --export-secret-keys >"$tmp/other.key"
g other --armor --export >"$tmp/other-public.asc"

# ---- the builder ------------------------------------------------------------
build() { # build <out> [VAR=value...]
  local out=$1
  shift
  env -u REPO_GPG_KEY -u REPO_GPG_KEY_FILE -u REPO_GPG_PASSPHRASE "$@" \
    bash "$BUILD" "$pkgs" "$out" >"$tmp/log" 2>&1
}
refused_build() { # refused_build <name> <message> <out> [VAR=value...]
  local name=$1 message=$2 out=$3
  shift 3
  if build "$out" "$@"; then
    bad "$name: the tree was built"
  elif ! grep -q -- "$message" "$tmp/log"; then
    bad "$name: refused, but not with '$message'"
  elif [ -e "$out/openidx-agent.asc" ]; then
    bad "$name: refused, but left a tree"
  else
    ok "$name is refused"
  fi
}

good="$tmp/www/good"
if build "$good" REPO_GPG_KEY="$subkey_only" REPO_GPG_PASSPHRASE="$pass"; then
  ok "a tree is built from a passphrase-protected signing subkey given in the environment"
else
  bad "building the tree"
  exit 1
fi
if build "$tmp/www/other" REPO_GPG_KEY_FILE="$tmp/other.key"; then
  ok "a tree is built from a key file"
else
  bad "building with a key file"
fi

refused_build "no key" "no signing key" "$tmp/r1"
refused_build "a key given twice" "not both" "$tmp/r2" REPO_GPG_KEY_FILE="$tmp/other.key" REPO_GPG_KEY="$subkey_only"
refused_build "a public key only" "exactly one secret key" "$tmp/r3" REPO_GPG_KEY_FILE="$tmp/good.asc"
refused_build "a wrong passphrase" "Bad passphrase" "$tmp/r4" REPO_GPG_KEY="$subkey_only" REPO_GPG_PASSPHRASE=wrong
refused_build "a validity of no days" "REPO_VALID_DAYS" "$tmp/r5" REPO_GPG_KEY_FILE="$tmp/other.key" REPO_VALID_DAYS=0
if REPO_GPG_KEY_FILE="$tmp/other.key" bash "$BUILD" "$tmp/deb-amd64" "$tmp/r6" >"$tmp/log" 2>&1; then
  bad "a directory with no packages: the tree was built"
else
  ok "a directory with no packages is refused"
fi
if build "$good" REPO_GPG_KEY_FILE="$tmp/other.key"; then
  bad "an output directory in use: it was written over"
else
  ok "an output directory in use is refused"
fi

if grep -rq "PRIVATE KEY" "$good"; then bad "the tree holds private key material"; else ok "the tree holds no private key"; fi
release="$good/apt/dists/stable/Release"
if grep -q '^SHA256:' "$release" && ! grep -Eq '^(MD5Sum|SHA1|SHA512):' "$release" &&
  ! grep -Eq '^(MD5sum|SHA1|SHA512):' "$good"/apt/dists/stable/main/binary-*/Packages &&
  grep -q '^Valid-Until: ' "$release"; then
  ok "the Release has SHA256 only and a Valid-Until"
else
  bad "Release or Packages hashes, or no Valid-Until"
fi

# ---- the clients ------------------------------------------------------------
port=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -I -m http.server "$port" --bind 127.0.0.1 -d "$tmp/www" >"$tmp/http.log" 2>&1 &
server=$!
export no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
up=""
for _ in $(seq 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && { up=1; break; }
  sleep 0.2
done
[ -n "$up" ] || { echo "FAIL: the web server did not start" >&2; exit 1; }
url="http://127.0.0.1:$port"

n=0
# apt_get <tree> <arch>: apt update, then download the package, in a new private
# root that trusts only the good key. APT_PIN, when set, is the root's
# /etc/apt/preferences.
apt_get() {
  n=$((n + 1))
  local r="$tmp/apt-$n"
  mkdir -p "$r"/etc/apt/{apt.conf.d,preferences.d,trusted.gpg.d,sources.list.d} \
    "$r"/var/lib/apt/lists/partial "$r"/var/cache/apt/archives/partial "$r"/var/lib/dpkg
  : >"$r/var/lib/dpkg/status"
  printf '%s' "${APT_PIN:-}" >"$r/etc/apt/preferences"
  echo "deb [signed-by=$tmp/good.asc] $url/$1/apt stable main" >"$r/etc/apt/sources.list"
  # APT_CONFIG is read before anything else, so this machine's own apt.conf.d is
  # not: every directory is under $r.
  printf 'Dir "%s";\nDir::State::status "%s";\n' "$r" "$r/var/lib/dpkg/status" >"$r/apt.conf"
  local opts=(-o APT::Sandbox::User=root -o APT::Architecture="$2" -o APT::Architectures="$2"
    -o Debug::NoLocking=1 -o APT::Update::Error-Mode=any -o Acquire::http::Proxy=DIRECT)
  APT_CONFIG="$r/apt.conf" apt-get "${opts[@]}" update >"$tmp/log" 2>&1 || return 1
  APT_CONFIG="$r/apt.conf" apt-get "${opts[@]}" install -y -d openidx-agent >>"$tmp/log" 2>&1 || return 1
  compgen -G "$r/var/cache/apt/archives/openidx-agent_*.deb" >/dev/null
}

# dnf_get <tree> [repo line]: install the package with gpgcheck and repo_gpgcheck into a new
# install root that trusts only the good key.
dnf_get() {
  n=$((n + 1))
  local r="$tmp/dnf-$n"
  mkdir -p "$r/repos" "$r/root"
  printf '[openidx-agent]\nname=openidx-agent\nbaseurl=%s\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://%s\nskip_if_unavailable=0\n%s\n' \
    "$url/$1/rpm" "$tmp/good.asc" "${2:-}" >"$r/repos/openidx.repo"
  printf '[main]\nreposdir=%s\ncachedir=%s\nlogdir=%s\n' "$r/repos" "$r/cache" "$r/log" >"$r/dnf.conf"
  "${DNF[@]}" -c "$r/dnf.conf" --installroot="$r/root" --releasever=1 --setopt=reposdir="$r/repos" \
    --forcearch=x86_64 -y install openidx-agent >"$tmp/log" 2>&1 || return 1
  rpm --root "$r/root" -q openidx-agent >/dev/null 2>&1
}

accepted() { # accepted <name> <command...>
  local name=$1
  shift
  if "$@"; then ok "$name is accepted"; else bad "$name was refused"; fi
}
refused() { # refused <name> <extended regex in the client's output> <command...>
  local name=$1 message=$2
  shift 2
  if "$@"; then
    bad "$name was accepted"
  elif ! grep -Eqi -- "$message" "$tmp/log"; then
    bad "$name: refused, but not for '$message'"
  else
    ok "$name is refused"
  fi
}

# copy <name>: a fresh copy of the good tree to damage.
copy() {
  cp -R "$good" "$tmp/www/$1"
  echo "$tmp/www/$1"
}
# flip <file>: change one byte in the middle, keeping the size.
flip() {
  python3 -I -c 'import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[len(b) // 2] ^= 1
open(p, "wb").write(b)' "$1"
}
# resign <dists/stable dir> <Valid-Until>: the good key signs a Release again.
resign() {
  sed -i "s/^Valid-Until: .*/Valid-Until: $2/" "$1/Release"
  rm -f "$1/InRelease" "$1/Release.gpg"
  g good --passphrase "$pass" --digest-algo SHA256 --clearsign -o "$1/InRelease" "$1/Release"
  g good --passphrase "$pass" --digest-algo SHA256 --armor --detach-sign -o "$1/Release.gpg" "$1/Release"
}

accepted "apt: the repository (amd64)" apt_get good amd64
accepted "apt: the repository (arm64)" apt_get good arm64

t=$(copy deb-changed)
flip "$t/apt/pool/main/amd64/openidx-agent_1.2.3_amd64.deb"
refused "apt: a changed package" 'hash sum mismatch' apt_get deb-changed amd64

t=$(copy index-changed)
sed -i 's/^Description: test/Description: tset/' "$t/apt/dists/stable/main/binary-amd64/Packages"
gzip -9nkf "$t/apt/dists/stable/main/binary-amd64/Packages"
refused "apt: a changed index" 'hash sum mismatch|unexpected size' apt_get index-changed amd64

t=$(copy release-changed)
sed -i 's/^Label: .*/Label: changed/' "$t/apt/dists/stable/InRelease"
refused "apt: a changed InRelease" 'BADSIG|invalid signature|not signed' apt_get release-changed amd64

t=$(copy detached)
rm "$t/apt/dists/stable/InRelease"
accepted "apt: Release with Release.gpg, without InRelease," apt_get detached amd64
sed -i 's/^Label: .*/Label: changed/' "$t/apt/dists/stable/Release"
refused "apt: a changed Release under Release.gpg" 'BADSIG|invalid signature|not signed' apt_get detached amd64

refused "apt: a repository signed with another key" 'NO_PUBKEY|not signed' apt_get other amd64

t=$(copy resigned)
resign "$t/apt/dists/stable" "$(date -u -d '+1 day' '+%a, %d %b %Y %H:%M:%S UTC')"
accepted "apt: a Release signed again with a later Valid-Until" apt_get resigned amd64
t=$(copy expired)
resign "$t/apt/dists/stable" "$(date -u -d '-1 day' '+%a, %d %b %Y %H:%M:%S UTC')"
refused "apt: an expired Release" 'expired' apt_get expired amd64

# The guide's two ways to leave a machine to the agent's own update channel.
APT_PIN=$'Package: openidx-agent\nPin: release o=OpenIDX\nPin-Priority: -1\n'
refused "apt: an install from a pinned-away repository" 'no installation candidate|unable to locate' apt_get good amd64
APT_PIN=""

accepted "dnf: the repository" dnf_get good

refused "dnf: an install of an excluded package" 'no match|unable to find|filtered out' \
  dnf_get good excludepkgs=openidx-agent

t=$(copy rpm-changed)
flip "$(echo "$t"/rpm/openidx-agent-*.x86_64.rpm)"
refused "dnf: a changed package" 'checksum|no more mirrors' dnf_get rpm-changed

t=$(copy repodata-changed)
flip "$(echo "$t"/rpm/repodata/*-primary.xml.gz)"
refused "dnf: a changed index" 'checksum|no more mirrors' dnf_get repodata-changed

t=$(copy repomd-changed)
sed -i 's|<revision>[0-9]*</revision>|<revision>1</revision>|' "$t/rpm/repodata/repomd.xml"
refused "dnf: a changed repomd.xml" 'gpg|signature' dnf_get repomd-changed

refused "dnf: a repository signed with another key" 'gpg|signature' dnf_get other

# The metadata is the good key's; only the package is not signed with it. This
# is what gpgcheck=1 is for.
t=$(copy rpm-unsigned)
cp "$pkgs"/openidx-agent-*.x86_64.rpm "$t/rpm/"
createrepo_c --quiet --general-compress-type gz "$t/rpm"
rm -f "$t/rpm/repodata/repomd.xml.asc"
g good --passphrase "$pass" --armor --detach-sign -o "$t/rpm/repodata/repomd.xml.asc" "$t/rpm/repodata/repomd.xml"
refused "dnf: an unsigned package in a signed index" 'not signed|GPG check FAILED' dnf_get rpm-unsigned

echo
if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed" >&2
  exit 1
fi
echo "all checks passed"
