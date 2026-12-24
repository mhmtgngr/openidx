#!/usr/bin/env bash
# fill-env-secrets.sh -- replace the CHANGE_THIS secrets of an env file.
# Usage: ./scripts/fill-env-secrets.sh <env-file>
#
# Every line NAME=CHANGE_THIS... gets a random value of 32 letters and digits,
# which is what ENCRYPTION_KEY has to be and needs no escaping in a connection
# string; VAULT_KEK gets 32 random bytes in base64. Everything else in the file stays, so a second run changes nothing.
# Values another party issues (SMTP_*) are left for you and are listed.

set -euo pipefail

FILE="${1:?usage: fill-env-secrets.sh <env-file>}"
[ -f "$FILE" ] || { echo "fill-env-secrets: $FILE does not exist" >&2; exit 1; }

secret() {
  local out=""
  while [ "${#out}" -lt 32 ]; do
    out+="$(openssl rand -base64 48 | tr -d '+/=\n')"
  done
  printf '%s' "${out:0:32}"
}

tmp="$(mktemp "${FILE}.XXXXXX")" # mode 0600, beside the file it replaces
trap 'rm -f "$tmp"' EXIT
elastic="" filled=0
while IFS= read -r line || [ -n "$line" ]; do
  if [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=CHANGE_THIS ]]; then
    name="${BASH_REMATCH[1]}"
    case "$name" in
      SMTP_*) echo "still yours to set: $name" ;;
      # Two names for the password of one Elasticsearch user.
      ELASTIC_PASSWORD | ELASTICSEARCH_PASSWORD)
        elastic="${elastic:-$(secret)}"
        line="$name=$elastic" filled=$((filled + 1)) ;;
      # Read as base64 or hex, and must come to 32 bytes.
      VAULT_KEK) line="$name=$(openssl rand -base64 32)" filled=$((filled + 1)) ;;
      *) line="$name=$(secret)" filled=$((filled + 1)) ;;
    esac
  fi
  printf '%s\n' "$line" >>"$tmp"
done <"$FILE"
mv "$tmp" "$FILE"
echo "$FILE: $filled secret(s) generated, readable by its owner only"
