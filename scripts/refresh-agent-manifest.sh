#!/usr/bin/env bash
# Give a published latest.json a new expiry: sign it again, changing nothing
# else. Agents refuse a channel manifest past its expiry (agent/internal/
# updater/trust.go), so agent-channel-refresh.yml runs this monthly.
#
# Usage: refresh-agent-manifest.sh <latest.json> <key.pem> <publisher.cer> <days> <version>
#
# <version> is the newest release of the channel the manifest came from
# (newest-agent-release.sh), and any other is refused: a new expiry on an old
# manifest would hold a fleet on that version, which the expiry exists to stop.
#
# The manifest's first signature has to verify against the publisher first:
# what is on the release page is input, and signing it unchecked would make
# anyone who can write there a publisher.
set -euo pipefail

[ $# -eq 5 ] || { echo "usage: $0 <latest.json> <key.pem> <publisher.cer> <days> <version>" >&2; exit 2; }
manifest="$1" key="$2" cer="$3" days="$4" newest="$5"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

expires="$(python3 -c 'import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$days")"

# The two canonical forms (signingInput, signingInputV2) and the old signature.
python3 - "$manifest" "$work" "$expires" "$newest" <<'PY'
import base64, json, sys
manifest, work, expires, newest = sys.argv[1:]
with open(manifest, encoding="utf-8-sig") as f:
    m = json.load(f)
if m["version"] != newest:
    sys.exit(f"refresh-agent-manifest: the manifest serves {m['version']!r} and the newest release is {newest!r}; not signing it")
fields = [(k, m[k]) for k in ("version", "url", "sha256")]
if any("\n" in v or "\r" in v for _, v in fields):
    sys.exit("a manifest field contains a line break")
def form(domain, fields):
    return (domain + "\n" + "".join(f"{k}={v}\n" for k, v in fields)).encode()
with open(work + "/v1", "wb") as f:
    f.write(form("openidx-agent-update-manifest/v1", fields))
with open(work + "/v2", "wb") as f:
    f.write(form("openidx-agent-update-manifest/v2", fields + [("expires", expires)]))
with open(work + "/sig1", "wb") as f:
    f.write(base64.b64decode(m["signature"], validate=True))
PY

openssl x509 -inform DER -in "$cer" -pubkey -noout >"$work/pub.pem"
openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig1" "$work/v1" >/dev/null || {
  echo "refresh-agent-manifest: $manifest is not signed by $cer; not signing it" >&2
  exit 1
}
openssl dgst -sha256 -sign "$key" -out "$work/sig2" "$work/v2"
openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig2" "$work/v2" >/dev/null || {
  echo "refresh-agent-manifest: the key does not match $cer; every agent would refuse the result" >&2
  exit 1
}

python3 - "$manifest" "$work" "$expires" <<'PY'
import base64, json, sys
manifest, work, expires = sys.argv[1:]
with open(manifest, encoding="utf-8-sig") as f:
    m = json.load(f)
m["expires"] = expires
with open(work + "/sig2", "rb") as f:
    m["signature_v2"] = base64.b64encode(f.read()).decode()
with open(manifest, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
PY
echo "refresh-agent-manifest: $(basename "$manifest") serves $newest and is good until $expires"
