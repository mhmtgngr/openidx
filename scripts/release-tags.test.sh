#!/usr/bin/env bash
# A release takes the names it should, and no others.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
expect() { # expect <version> <existing tags> <wanted, space separated>
  local got
  got="$(tr ' ' '\n' <<<"$2" | scripts/release-tags.sh "$1" | paste -sd' ')"
  if [ "$got" = "$3" ]; then echo "  ok   $1 after [$2]"; else
    echo "  FAIL $1 after [$2]: got '$got', wanted '$3'"
    fail=1
  fi
}
expect v2.0.0 "v1.53.0 v1.9.0" "v2.0.0 2.0.0 v2.0 2.0 v2 2 stable"
expect v2.0.0 "v1.53.0 v2.0.0 v2.0.0-rc.1" "v2.0.0 2.0.0 v2.0 2.0 v2 2 stable"
expect v2.0.0-rc.1 "v1.53.0" "v2.0.0-rc.1 2.0.0-rc.1"
expect v2.0.5 "v1.53.0 v2.0.4 v2.1.0" "v2.0.5 2.0.5 v2.0 2.0"
expect v1.53.1 "v1.53.0 v2.0.0" "v1.53.1 1.53.1 v1.53 1.53 v1 1"
expect v2.1.0 "v2.0.9 v2.1.0-rc.1 v3.0.0-rc.1" "v2.1.0 2.1.0 v2.1 2.1 v2 2 stable"
expect v2.10.0 "v2.9.0" "v2.10.0 2.10.0 v2.10 2.10 v2 2 stable"
expect v2.9.1 "v2.10.0" "v2.9.1 2.9.1 v2.9 2.9"
expect v2.0.0 "agent-v3.0.0" "v2.0.0 2.0.0 v2.0 2.0 v2 2 stable"
expect v1.0.0 "" "v1.0.0 1.0.0 v1.0 1.0 v1 1 stable"
for bad in 2.0.0 v2.0 "" 'v2.0.0 $(id)'; do
  if scripts/release-tags.sh "$bad" </dev/null >/dev/null 2>&1; then echo "  FAIL accepted '$bad'"; fail=1; else echo "  ok   refuses '$bad'"; fi
done
exit "$fail"
