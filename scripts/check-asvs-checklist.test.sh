#!/usr/bin/env bash
# Tests for check-asvs-checklist.sh: it must pass a consistent checklist and go
# red on each kind of drift it exists to catch.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
DOC="$WORK/docs/security/asvs-5.0-l2-checklist.md"
mkdir -p "$(dirname "$DOC")" "$WORK/src"
: >"$WORK/src/proof.go"
: >"$WORK/docs/choice.md"
failures=0

write_good() {
  cat >"$DOC" <<'DOC'
| Status | Level 1 | Level 2 | Total |
|---|---|---|---|
| Met | 1 | 0 | 1 |
| Partly met | 0 | 2 | 2 |
| Not met | 0 | 0 | 0 |
| Not applicable | 0 | 1 | 1 |
| All | 1 | 3 | 4 |

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V1.1.1 | 1 | one | Met | `src/proof.go` |
| V1.1.2 | 2 | two | Partly met | planned |
| V1.1.3 | 2 | three | Partly met | deployment choice, see `docs/choice.md` |
| V1.1.4 | 2 | four | Not applicable | no such feature |
DOC
}

expect() { # want(0|1) name
  local got=0
  ASVS_ROOT="$WORK" bash "$HERE/check-asvs-checklist.sh" >/dev/null 2>&1 || got=1
  if [ "$got" = "$1" ]; then
    echo "ok   $2"
  else
    echo "FAIL $2 (exit $got, want $1)"
    failures=$((failures + 1))
  fi
}

mutate() { # name sed-expression
  write_good
  sed -i.bak "$2" "$DOC"
  expect 1 "$1"
}

write_good
expect 0 "a consistent checklist passes"
mutate "a repeated ID" 's/| V1.1.2 |/| V1.1.1 |/'
mutate "an unknown status" 's/| two | Partly met |/| two | Mostly met |/'
mutate "an unknown level" 's/| V1.1.4 | 2 |/| V1.1.4 | 3 |/'
mutate "counts that disagree with the rows" 's/| Met | 1 | 0 | 1 |/| Met | 2 | 0 | 2 |/'
mutate "an evidence path that does not exist" 's#src/proof.go#src/gone.go#'
mutate "a Met row without a path" 's#`src/proof.go`#trust us#'
mutate "details in a Partly met row" 's/| planned |/| planned, because of X |/'
mutate "details in an extra column" 's/| planned |/| planned | because of X |/'
mutate "a deployment note naming a missing document" 's#docs/choice.md#docs/gone.md#'
rm "$DOC"
expect 1 "a missing checklist"

[ "$failures" -eq 0 ] || exit 1
