#!/usr/bin/env bash
#
# build-agent-package-repo.sh — a directory of released agent packages in, a
# signed apt and yum repository out, as plain files for any static web server.
# Operator guide: docs/runbooks/agent-package-repo.md
#
# Usage: build-agent-package-repo.sh <packages-dir> <output-dir>
#   <packages-dir>  holds the .deb and .rpm files to publish (not searched below)
#   <output-dir>    must not exist, or be empty
#
# The signing key is an OpenPGP private key, given exactly one of these ways:
#   REPO_GPG_KEY_FILE   path to the exported secret key
#   REPO_GPG_KEY        the exported secret key itself
# and REPO_GPG_PASSPHRASE when the key has one.
#
#   REPO_SUITE       apt suite (default: stable)
#   REPO_VALID_DAYS  days until apt refuses the Release file (default: 90)
#
# The tree:
#   openidx-agent.asc                  the public key
#   apt/dists/<suite>/InRelease, Release, Release.gpg, main/binary-<arch>/
#   apt/pool/main/<arch>/*.deb
#   rpm/*.rpm                          copies, each signed with the key
#   rpm/repodata/repomd.xml, repomd.xml.asc
#
# Needs gpg, apt-ftparchive and dpkg-deb for .deb files, createrepo_c and
# rpmsign for .rpm files. Anything missing or failing leaves no output tree.
set -euo pipefail
export LC_ALL=C
# rpmsign warns when it finds no terminal to name.
export GPG_TTY=/dev/null

die() {
  echo "build-agent-package-repo: $*" >&2
  exit 1
}

[ $# -eq 2 ] || die "usage: $0 <packages-dir> <output-dir>"
src=$1
out=$2
suite=${REPO_SUITE:-stable}
days=${REPO_VALID_DAYS:-90}

[ -d "$src" ] || die "$src is not a directory"
[[ "$suite" =~ ^[a-z][a-z0-9-]*$ ]] || die "REPO_SUITE must be lower-case letters, digits and hyphens"
[[ "$days" =~ ^[1-9][0-9]{0,3}$ ]] || die "REPO_VALID_DAYS must be a whole number of days, 1 or more"
if [ -e "$out" ]; then
  if [ ! -d "$out" ] || [ -n "$(ls -A "$out")" ]; then
    die "$out exists and is not an empty directory"
  fi
fi
if [ -n "${REPO_GPG_KEY_FILE:-}" ] && [ -n "${REPO_GPG_KEY:-}" ]; then
  die "set REPO_GPG_KEY_FILE or REPO_GPG_KEY, not both"
fi
[ -n "${REPO_GPG_KEY_FILE:-}${REPO_GPG_KEY:-}" ] || die "no signing key: set REPO_GPG_KEY_FILE or REPO_GPG_KEY"

shopt -s nullglob
debs=("$src"/*.deb)
rpms=("$src"/*.rpm)
[ $((${#debs[@]} + ${#rpms[@]})) -gt 0 ] || die "no .deb or .rpm files in $src"

need() { command -v "$1" >/dev/null || die "$1 is not installed"; }
need gpg
if [ ${#debs[@]} -gt 0 ]; then
  need apt-ftparchive
  need dpkg-deb
fi
if [ ${#rpms[@]} -gt 0 ]; then
  need createrepo_c
  need rpmsign
fi

umask 077
work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
mkdir "$GNUPGHOME"
cleanup() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

# The keyring, and the passphrase, live only in $work. rpmsign runs gpg with the
# same GNUPGHOME, so it reads the same settings.
{
  echo "batch"
  echo "digest-algo SHA256"
  if [ -n "${REPO_GPG_PASSPHRASE:-}" ]; then
    printf '%s' "$REPO_GPG_PASSPHRASE" >"$work/passphrase"
    echo "pinentry-mode loopback"
    echo "passphrase-file $work/passphrase"
  fi
} >"$GNUPGHOME/gpg.conf"

if [ -n "${REPO_GPG_KEY_FILE:-}" ]; then
  [ -r "$REPO_GPG_KEY_FILE" ] || die "cannot read REPO_GPG_KEY_FILE"
  gpg --quiet --import "$REPO_GPG_KEY_FILE" || die "the signing key could not be imported"
else
  printf '%s\n' "$REPO_GPG_KEY" | gpg --quiet --import || die "the signing key could not be imported"
fi
unset REPO_GPG_KEY REPO_GPG_PASSPHRASE
listing=$(gpg --with-colons --list-secret-keys)
[ "$(grep -c '^sec' <<<"$listing" || true)" -eq 1 ] || die "the key material must hold exactly one secret key"
fpr=$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"$listing")

# Built under $work and copied into place at the end.
tree="$work/tree"
mkdir "$tree"
gpg --armor --export "$fpr" >"$tree/openidx-agent.asc"

safe_name() {
  [[ "${1##*/}" =~ ^[A-Za-z0-9][A-Za-z0-9._~+-]*$ ]] || die "unexpected characters in the file name ${1##*/}"
}

if [ ${#debs[@]} -gt 0 ]; then
  apt="$tree/apt"
  dist="$apt/dists/$suite"
  archs=()
  for deb in "${debs[@]}"; do
    safe_name "$deb"
    arch=$(dpkg-deb -f "$deb" Architecture)
    [[ "$arch" =~ ^[a-z0-9]+$ ]] || die "${deb##*/}: unexpected architecture"
    if [ ! -d "$apt/pool/main/$arch" ]; then
      mkdir -p "$apt/pool/main/$arch" "$dist/main/binary-$arch"
      archs+=("$arch")
    fi
    cp "$deb" "$apt/pool/main/$arch/"
  done
  sha256_only=(
    -o APT::FTPArchive::MD5=false
    -o APT::FTPArchive::SHA1=false
    -o APT::FTPArchive::SHA512=false
  )
  for arch in "${archs[@]}"; do
    (cd "$apt" && apt-ftparchive "${sha256_only[@]}" packages "pool/main/$arch") >"$dist/main/binary-$arch/Packages"
    gzip -9nk "$dist/main/binary-$arch/Packages"
  done
  apt-ftparchive "${sha256_only[@]}" \
    -o APT::FTPArchive::Release::Origin=OpenIDX \
    -o APT::FTPArchive::Release::Label="OpenIDX agent" \
    -o APT::FTPArchive::Release::Suite="$suite" \
    -o APT::FTPArchive::Release::Codename="$suite" \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures="${archs[*]}" \
    -o APT::FTPArchive::Release::ValidTime="$((days * 86400))" \
    release "$dist" >"$work/Release"
  mv "$work/Release" "$dist/Release"
  gpg --local-user "$fpr" --clearsign --output "$dist/InRelease" "$dist/Release"
  gpg --local-user "$fpr" --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"
fi

if [ ${#rpms[@]} -gt 0 ]; then
  mkdir "$tree/rpm"
  for rpm in "${rpms[@]}"; do
    safe_name "$rpm"
    cp "$rpm" "$tree/rpm/"
  done
  # gpgcheck=1 needs a signature in each package. The released files have none,
  # so the copies are signed here; their SHA-256 then differs from the release's.
  rpmsign --define "_gpg_name $fpr" --addsign "$tree/rpm"/*.rpm >/dev/null
  createrepo_c --quiet --checksum sha256 --general-compress-type gz --no-database "$tree/rpm"
  gpg --local-user "$fpr" --armor --detach-sign \
    --output "$tree/rpm/repodata/repomd.xml.asc" "$tree/rpm/repodata/repomd.xml"
fi

# A web server reads these; nothing in the tree is secret.
chmod -R u=rwX,go=rX "$tree"
(umask 022 && mkdir -p "$out")
cp -R "$tree/." "$out/"
chmod -R u=rwX,go=rX "$out"
echo "build-agent-package-repo: ${#debs[@]} deb and ${#rpms[@]} rpm package(s) in $out, signed by $fpr"
