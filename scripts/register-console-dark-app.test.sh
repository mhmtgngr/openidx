#!/usr/bin/env bash
# Test for register-console-dark-app.sh: the script is retired. Every way of
# calling it must fail with the reason and write (or print) no route. No DB
# needed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "FAIL: $1"; echo "--- output ---"; echo "${OUT:-}"; exit 1; }

check_refused() {
	if OUT="$(env "$@" bash "$HERE/register-console-dark-app.sh" 2>&1)"; then
		fail "the retired script succeeded ($*)"
	fi
	echo "$OUT" | grep -q "no longer usable"     || fail "no 'no longer usable' notice ($*)"
	echo "$OUT" | grep -q "reserved"             || fail "the reason (reserved service name) is missing ($*)"
	if echo "$OUT" | grep -qE "INSERT INTO|Registered"; then
		fail "the retired script still writes or prints a route ($*)"
	fi
}

check_refused DRY_RUN=1
check_refused DRY_RUN=1 CONSOLE_UPSTREAM=console-upstream.example.test:8443
check_refused DRY_RUN=0 CONSOLE_UPSTREAM=console-upstream.example.test:8443 ZITI_SERVICE=openidx-console

# The reason rests on openidx-console being one of the reconciler's dark
# services, whose names it keeps for the install.
grep -q '"openidx-console"' "$HERE/../internal/access/ziti_reconciler.go" \
	|| fail "openidx-console is no longer in defaultDarkServices(); the script's reason is out of date"

echo "PASS: register-console-dark-app.sh refuses with its reason and writes nothing"
