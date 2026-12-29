#!/usr/bin/env bash
# Tests install.sh against a local file server: a good package installs, and a
# tampered one, a missing or incomplete SHA256SUMS and a bad or missing release
# signature are refused with nothing installed. cosign, sudo, systemctl and
# chown are stand-ins; nothing outside a temporary directory is touched.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for c in curl python3 sha256sum; do command -v "$c" >/dev/null || { echo "install.test: $c is required" >&2; exit 1; }; done

TMP="$(mktemp -d)"
server=""
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; rm -rf "$TMP"' EXIT

mkdir -p "$TMP/www/downloads" "$TMP/tools" "$TMP/cosign-ok" "$TMP/cosign-bad"
printf '#!/bin/sh\nexec "$@"\n' >"$TMP/tools/sudo"
printf '#!/bin/sh\nexit 0\n' >"$TMP/tools/systemctl"
printf '#!/bin/sh\nexit 0\n' >"$TMP/tools/chown"
# The stand-in cosign records its arguments and answers as the case says.
printf '#!/bin/sh\necho "$@" >>"%s/cosign.args"\nexit 0\n' "$TMP" >"$TMP/cosign-ok/cosign"
printf '#!/bin/sh\nexit 1\n' >"$TMP/cosign-bad/cosign"
chmod +x "$TMP"/tools/* "$TMP"/cosign-*/cosign

# The PATH without any real cosign, so "cosign absent" means absent: a
# directory that holds one is replaced by links to everything else in it.
sys=""
IFS=: read -ra dirs <<<"$PATH"
for i in "${!dirs[@]}"; do
  d="${dirs[$i]}"
  if [ -x "$d/cosign" ]; then
    mkdir "$TMP/path$i"
    for f in "$d"/*; do [ "${f##*/}" = cosign ] || ln -s "$f" "$TMP/path$i/${f##*/}"; done
    d="$TMP/path$i"
  fi
  sys="$sys:$d"
done

port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$TMP/www" >/dev/null 2>&1 &
server=$!
URL="http://127.0.0.1:$port"
for _ in $(seq 50); do curl -fs "$URL/" >/dev/null && break; sleep 0.1; done

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; *) arch=arm64 ;; esac
name="openidx-agent-$os-$arch"
D="$TMP/www/downloads"

publish() { # a release as the server serves it
  rm -f "$D"/* "$TMP/installed" "$TMP/ran" "$TMP/cosign.args"
  printf '#!/bin/sh\necho "$@" >>"%s/ran"\n' "$TMP" >"$D/$name"
  local sha
  sha="$(sha256sum "$D/$name" | cut -d' ' -f1)"
  printf '{"bin-%s-%s":{"filename":"%s","sha256":"%s","url":"/downloads/%s"}}' \
    "$os" "$arch" "$name" "$sha" "$name" >"$D/agent-manifest.json"
  printf '%s  %s\n' "$sha" "$name" >"$D/SHA256SUMS"
  echo sig >"$D/SHA256SUMS.sig"
  echo pem >"$D/SHA256SUMS.pem"
}
# The server's manifest follows the file, so only SHA256SUMS can tell.
tamper() {
  echo '# changed' >>"$D/$name"
  local sha
  sha="$(sha256sum "$D/$name" | cut -d' ' -f1)"
  sed -i "s/\"sha256\":\"[0-9a-f]*\"/\"sha256\":\"$sha\"/" "$D/agent-manifest.json"
}

pass=0; fail=0
run() { # run <ok|refused> <case> <text the output must hold> <cosign dir|-> [args...]
  local want="$1" case="$2" text="$3" cs="$4" out rc path
  shift 4
  path="$TMP/tools$sys"
  [ "$cs" = - ] || path="$TMP/$cs:$path"
  out="$(PATH="$path" sh "$HERE/install.sh" --server "$URL" --code c0de --format bin --dest "$TMP/installed" "$@" 2>&1)"
  rc=$?
  if ! grep -qF -- "$text" <<<"$out"; then
    echo "  FAIL $case: no '$text' in the output (rc=$rc)"; echo "$out" | sed 's/^/       /'; fail=$((fail + 1))
  elif [ "$want" = ok ] && [ "$rc" -eq 0 ] && [ -x "$TMP/installed" ] && grep -q enroll "$TMP/ran"; then
    echo "  ok   $case"; pass=$((pass + 1))
  elif [ "$want" = refused ] && [ "$rc" -ne 0 ] && [ ! -e "$TMP/installed" ] && [ ! -e "$TMP/ran" ]; then
    echo "  ok   $case"; pass=$((pass + 1))
  else
    echo "  FAIL $case (rc=$rc, wanted $want)"; echo "$out" | sed 's/^/       /'; fail=$((fail + 1))
  fi
}

publish
run ok "good package, no cosign" "cosign is not installed" -

publish
run ok "good package, good signature" "Release signature verified." cosign-ok
if grep -q 'verify-blob .*windows-client-build.*SHA256SUMS' "$TMP/cosign.args" 2>/dev/null; then
  echo "  ok   cosign is asked for the agent release workflow's signature"; pass=$((pass + 1))
else
  echo "  FAIL cosign was not asked for the agent release workflow's signature"; fail=$((fail + 1))
fi

publish; printf '%s *%s\n' "$(sha256sum "$D/$name" | cut -d' ' -f1)" "$name" >"$D/SHA256SUMS"
run ok "binary-mode checksum line" "SHA256SUMS verified." -

publish; tamper
run refused "tampered package" "does not match SHA256SUMS" -

publish; tamper
run refused "tampered package, unsigned checksums allowed" "does not match SHA256SUMS" cosign-ok --unsigned-checksums

publish; echo '# changed' >>"$D/$name"
run refused "package differs from the manifest" "sha256 mismatch" -

publish; rm "$D/SHA256SUMS"
run refused "no SHA256SUMS" "cannot fetch" -

publish; rm "$D/SHA256SUMS"
run refused "no SHA256SUMS, unsigned checksums allowed" "cannot fetch" - --unsigned-checksums

publish; sed -i "s/  $name\$/  $name.old/" "$D/SHA256SUMS"
run refused "SHA256SUMS does not list the package" "does not list" -

publish
run refused "bad signature" "does not verify" cosign-bad

publish; rm "$D/SHA256SUMS.sig"
run refused "no signature, cosign present" "cannot be fetched" cosign-ok

publish; rm "$D/SHA256SUMS.pem"
run refused "no certificate, cosign present" "cannot be fetched" cosign-ok

publish; rm "$D/SHA256SUMS.sig" "$D/SHA256SUMS.pem"
run ok "own checksums, said so" "signature of SHA256SUMS is not checked" cosign-bad --unsigned-checksums

echo "install.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
