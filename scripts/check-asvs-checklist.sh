#!/usr/bin/env bash
#
# check-asvs-checklist.sh — docs/security/asvs-5.0-l2-checklist.md must stay
# consistent with itself and with the tree.
#
# The checklist is a public statement about the product. Its counts are the part
# people quote and its evidence paths are the part nobody re-reads, so both rot
# without anybody noticing. This checks that every requirement ID appears once,
# every level and status is a known one, the counts table equals the rows, a
# Met row names evidence, every path a row names exists, and a Partly met or
# Not met row carries only the neutral note (the file is public: the mechanics
# of a gap are not written here).
#
# It does not judge whether a status is right. That takes reading the code.
#
# Usage: check-asvs-checklist.sh
#   ASVS_ROOT overrides the tree that is checked (used by the .test.sh).
set -euo pipefail

ROOT="${ASVS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DOC=docs/security/asvs-5.0-l2-checklist.md
fail=0
err() { echo "check-asvs-checklist: $*" >&2; fail=1; }

[ -f "$ROOT/$DOC" ] || { err "$DOC is missing"; exit 1; }

statuses=('Met' 'Partly met' 'Not met' 'Not applicable')
declare -A seen count
rows=0

trim() { local s="${1#"${1%%[![:space:]]*}"}"; printf '%s' "${s%"${s##*[![:space:]]}"}"; }

while IFS='|' read -r _ id level _ status note rest; do
  id=$(trim "$id") level=$(trim "$level") status=$(trim "$status") note=$(trim "$note")
  rows=$((rows + 1))
  [ -z "$(trim "$rest")" ] || err "$id: the row has more than five columns"
  [[ "$id" =~ ^V[0-9]+\.[0-9]+\.[0-9]+$ ]] || err "bad ID '$id'"
  [ -z "${seen[$id]:-}" ] || err "$id appears more than once"
  seen[$id]=1
  [[ "$level" == 1 || "$level" == 2 ]] || { err "$id: level '$level' is not 1 or 2"; continue; }
  case "$status" in
    'Met' | 'Partly met' | 'Not met' | 'Not applicable') ;;
    *) err "$id: unknown status '$status'"; continue ;;
  esac
  count["$status,$level"]=$((${count["$status,$level"]:-0} + 1))

  paths=$(grep -o '`[^`]*`' <<<"$note" | tr -d '`' || true)
  while IFS= read -r p; do
    [ -z "$p" ] || [ -e "$ROOT/$p" ] || err "$id: evidence path '$p' does not exist"
  done <<<"$paths"

  case "$status" in
    'Met')
      [ -n "$paths" ] || err "$id: Met without an evidence path" ;;
    'Partly met' | 'Not met')
      [[ "$note" == planned || "$note" =~ ^deployment\ choice,\ see\ \`[^\`]+\`$ ]] ||
        err "$id: the note of a $status row must be 'planned' or 'deployment choice, see \`<doc>\`'" ;;
  esac
done < <(grep -E '^\| *V[0-9]' "$ROOT/$DOC" || true)

[ "$rows" -gt 0 ] || err "no requirement rows found"

# The counts table: | Status | Level 1 | Level 2 | Total |
expect() { # label level1 level2
  local want="| $1 | $2 | $3 | $(($2 + $3)) |"
  grep -qxF "$want" "$ROOT/$DOC" || err "counts table does not match the rows; expected: $want"
}
all1=0 all2=0
for s in "${statuses[@]}"; do
  one=${count["$s,1"]:-0} two=${count["$s,2"]:-0}
  expect "$s" "$one" "$two"
  all1=$((all1 + one)) all2=$((all2 + two))
done
expect All "$all1" "$all2"

[ "$fail" -eq 0 ] && echo "check-asvs-checklist: $rows requirements, counts and evidence paths agree"
exit "$fail"
