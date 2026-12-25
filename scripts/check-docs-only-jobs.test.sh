#!/usr/bin/env bash
# The count goes up with a job nobody gated, and only then.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
fail=0
stage() { rm -f "$W"/*; cp "$root"/.github/workflows/*.yml "$W/"; }
count() { OPENIDX_WORKFLOW_DIR="$W" bash "$root/scripts/check-docs-only-jobs.sh" 2>&1 | grep -oE 'runs [0-9]+' | grep -oE '[0-9]+'; }
is() { if [ "$2" = "$3" ]; then echo "  ok   $1"; else echo "  FAIL $1: $2, wanted $3"; fail=1; fi; }
stage; base="$(count)"
wf() { printf 'on:\n  pull_request:\n%s\njobs:\n%s\n' "$1" "$2" >"$W/new.yml"; }
wf "" "  a: {runs-on: x}"; is "a workflow with no filter counts" "$(count)" $((base + 1))
wf "    paths: ['web/**']" "  a: {runs-on: x}"; is "a path filter that does not match" "$(count)" "$base"
wf "    paths: ['docs/**']" "  a: {runs-on: x}"; is "a path filter that matches" "$(count)" $((base + 1))
wf "    paths-ignore: ['**/*.md']" "  a: {runs-on: x}"; is "ignored documentation" "$(count)" "$base"
wf "" "  a: {runs-on: x, if: \"needs.c.outputs.go == 'true'\"}"; is "a job behind change detection" "$(count)" "$base"
wf "" "  a: {runs-on: x, strategy: {matrix: {v: [1, 2, 3]}}}"; is "every matrix leg counts" "$(count)" $((base + 3))
wf "" "  a: {runs-on: x, strategy: {matrix: {v: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]}}}"
if OPENIDX_WORKFLOW_DIR="$W" bash "$root/scripts/check-docs-only-jobs.sh" >/dev/null 2>&1; then is "ten or more is refused" passed refused; else is "ten or more is refused" refused refused; fi
exit "$fail"
