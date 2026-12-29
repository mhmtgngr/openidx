#!/usr/bin/env bash
# Write and sign the update manifest of each Linux package of an agent release:
# latest-linux-<goarch>-<deb|rpm>.json, in latest.json's format (agent/internal/
# updater). The Linux agent reads its own beside latest.json, which names the
# Windows installer.
#
# Usage: linux-agent-manifests.sh <version> <tag> <owner/repo> <packages-dir>
#          <out-dir> <key.pem> <publisher.cer> <days>
#
# The packages carry the names the release publishes them under: rename nfpm's
# "~" to "." first, as GitHub does.
set -euo pipefail

[ $# -eq 8 ] || { echo "usage: $0 <version> <tag> <owner/repo> <packages-dir> <out-dir> <key.pem> <publisher.cer> <days>" >&2; exit 2; }
version="$1" tag="$2" repo="$3" pkgs="$4" out="$5" key="$6" cer="$7" days="$8"
die() { echo "linux-agent-manifests: $*" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

expires="$(date -u -d "+$days days" +%Y-%m-%dT%H:%M:%SZ)"
openssl x509 -inform DER -in "$cer" -pubkey -noout >"$work/pub.pem"

# sign <input> <signature-file>: sign, and check it with the pinned public half.
sign() {
  openssl dgst -sha256 -sign "$key" -out "$2" "$1"
  openssl dgst -sha256 -verify "$work/pub.pem" -signature "$2" "$1" >/dev/null ||
    die "the key does not match $cer; every agent would refuse the release"
}

mkdir -p "$out"
for target in amd64:deb:_amd64.deb arm64:deb:_arm64.deb amd64:rpm:.x86_64.rpm arm64:rpm:.aarch64.rpm; do
  IFS=: read -r arch format suffix <<<"$target"
  found=("$pkgs"/openidx-agent*"$suffix")
  { [ "${#found[@]}" -eq 1 ] && [ -f "${found[0]}" ]; } || die "expected one openidx-agent*$suffix in $pkgs"
  name="$(basename "${found[0]}")"
  [[ "$name" =~ ^openidx-agent[A-Za-z0-9._-]+$ ]] || die "'$name' is not the name the release publishes it under"
  url="https://github.com/$repo/releases/download/$tag/$name"
  sha="$(sha256sum "${found[0]}" | cut -d' ' -f1)"
  sha="${sha#\\}"

  # The canonical forms of signingInput and signingInputV2.
  printf 'openidx-agent-update-manifest/v1\nversion=%s\nurl=%s\nsha256=%s\n' \
    "$version" "$url" "$sha" >"$work/v1"
  printf 'openidx-agent-update-manifest/v2\nversion=%s\nurl=%s\nsha256=%s\nexpires=%s\n' \
    "$version" "$url" "$sha" "$expires" >"$work/v2"
  sign "$work/v1" "$work/sig1"
  sign "$work/v2" "$work/sig2"

  manifest="$out/latest-linux-$arch-$format.json"
  printf '{\n  "version": "%s",\n  "url": "%s",\n  "sha256": "%s",\n  "signature": "%s",\n  "expires": "%s",\n  "signature_v2": "%s"\n}\n' \
    "$version" "$url" "$sha" "$(base64 <"$work/sig1" | tr -d '\r\n')" \
    "$expires" "$(base64 <"$work/sig2" | tr -d '\r\n')" >"$manifest"
  echo "linux-agent-manifests: $manifest names $name"
done
