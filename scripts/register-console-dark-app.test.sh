#!/usr/bin/env bash
# Test for register-console-dark-app.sh: asserts the DRY_RUN SQL declares the
# console as a Tier-1 BrowZer dark app with the exact Ziti service name the
# reconciler's defaultDarkServices() expects. No DB needed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(CONSOLE_UPSTREAM=console-upstream.example.test:8443 DRY_RUN=1 bash "$HERE/register-console-dark-app.sh")"

fail() { echo "FAIL: $1"; echo "--- output ---"; echo "$OUT"; exit 1; }

echo "$OUT" | grep -q "INSERT INTO proxy_routes"                 || fail "no proxy_routes insert"
echo "$OUT" | grep -q "'openidx-console'"                         || fail "route not named openidx-console"
echo "$OUT" | grep -q "ziti_service_name" && echo "$OUT" | grep -q "openidx-console" || fail "ziti service name missing"
echo "$OUT" | grep -q "browzer_enabled"                           || fail "browzer flag missing"
echo "$OUT" | grep -qi "https://console.tdv.org"                  || fail "console host wrong"
echo "$OUT" | grep -q "ON CONFLICT (name) DO UPDATE"              || fail "not idempotent (no upsert)"
# Must NOT touch the DB in dry-run.
echo "$OUT" | grep -qi "Registered console" && fail "dry-run must not claim to have registered"

# Cross-check: the ziti_service_name MUST equal what the Go reconciler models.
grep -q '"openidx-console"' "$HERE/../internal/access/ziti_reconciler.go" \
	|| fail "openidx-console not in defaultDarkServices() (reconciler/seed drift)"

# The upstream is the address the edge router dials for the route, so it must
# be set and must not be loopback: the reconciler refuses a loopback route
# target in direct mode (ziti_reconciler.go hostV1Target), and a script that
# prints such a row would register a console nothing can reach.
if OUT2="$(env -u CONSOLE_UPSTREAM DRY_RUN=1 bash "$HERE/register-console-dark-app.sh" 2>&1)"; then
	fail "an unset CONSOLE_UPSTREAM was accepted (it must be set to a non-loopback address)"
fi
for up in 127.0.0.1:8443 localhost:8443 '[::1]:8443' 0.0.0.0:8443; do
	if OUT2="$(CONSOLE_UPSTREAM="$up" DRY_RUN=1 bash "$HERE/register-console-dark-app.sh" 2>&1)"; then
		fail "a loopback upstream ($up) was accepted"
	fi
done
OUT3="$(CONSOLE_UPSTREAM=console-upstream.example.test:8443 DRY_RUN=1 bash "$HERE/register-console-dark-app.sh")" \
	|| fail "a routable upstream was refused"
echo "$OUT3" | grep -q "https://console-upstream.example.test:8443" || fail "the routable upstream is not the route's target"

echo "PASS: console registered as Tier-1 BrowZer dark app (openidx-console), idempotent, dry-run safe"
