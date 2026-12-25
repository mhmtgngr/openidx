#!/usr/bin/env bash
# The site's names come from the environment or the services' own env file, and
# a host that has neither is refused rather than guessed.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fails=0
run() { env -i PATH="$PATH" HOME="$t" "$@" bash -c '. ./site.sh; site_host && apps_domain' 2>&1; }
is() { if [ "$2" = "$3" ]; then echo "  OK  $1"; else echo "  FAIL  $1: got '$2', want '$3'"; fails=1; fi; }
mkdir -p "$t/.config/oidx"; f="$t/.config/oidx/common.env"

is "nothing set is refused" "$(run | grep -c 'which site')" 1
run >/dev/null; is "and fails" "$?" 1
printf 'OAUTH_ISSUER=https://id.file.example:8443/x\n' > "$f"
is "the env file's issuer" "$(run | paste -sd' ')" "id.file.example file.example"
is "the environment's issuer wins" "$(run OAUTH_ISSUER=https://id.env.example | paste -sd' ')" "id.env.example env.example"
is "an explicit host wins" "$(run OIDX_SITE_HOST=sso.set.example | paste -sd' ')" "sso.set.example set.example"
printf 'export OAUTH_ISSUER="https://id.file.example"\nACCESS_APPS_DOMAIN=apps.file.example\n' > "$f"
is "a quoted, exported issuer and its own apps domain" "$(run | paste -sd' ')" "id.file.example apps.file.example"
[ "$fails" = 0 ] && echo "site PASS" || exit 1
