#!/usr/bin/env bash
# Guard: every verification identity, documented or scripted, names the refs
# that really sign.
#
# A keyless signature's identity ends in "@<ref the workflow ran on>". A pattern
# that stops at "@" accepts a signature made by that workflow on any branch.
# So each pattern has to accept the signing refs and refuse every other one:
#   release.yml               main, v* tags
#   docker.yml                v* tags
#   windows-client-build.yml  main, agent-v* tags
#
# OPENIDX_REPO_ROOT overrides the repository root (used by the .test.sh).
set -euo pipefail

ROOT="${OPENIDX_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

fail=0
found=0
finding() {
  printf 'check-release-identities: %s\n' "$1" >&2
  fail=1
}

repo=mhmtgngr/openidx
base="https://github.com/$repo/.github/workflows"

# file:line:text of each --certificate-identity-regexp literal and of each
# variable that holds one. History (changelogs, plans) is not instructions.
hits="$(grep -rnE "(--certificate-identity(-regexp)? +['\"]\^|(SIGNER|signer|signed_by)[A-Za-z_]* *= *['\"]\^)" \
  --include='*.md' --include='*.sh' --include='*.ps1' --include='*.yml' \
  --exclude='*.test.sh' --exclude='check-release-identities.sh' \
  --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=changelog.d --exclude-dir=archive --exclude-dir=plans \
  . || true)"

while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  where="$(cut -d: -f1,2 <<<"$hit")"
  pattern="$(sed -nE "s/^[^^]*(\^[^'\"]*)['\"].*$/\1/p" <<<"${hit#"$where":}")"
  pattern="${pattern//'${{ github.repository }}'/$repo}"
  pattern="${pattern//'$repository'/$repo}"
  found=$((found + 1))
  case "$pattern" in
  *'release\.yml@'*) wf=release.yml good="heads/main tags/v1.2.3" bad="tags/agent-v1.2.3 heads/release/2.0" ;;
  *'docker\.yml@'*) wf=docker.yml good="tags/v1.2.3" bad="heads/main heads/release/2.0" ;;
  *'windows-client-build\.yml@'*) wf=windows-client-build.yml good="heads/main tags/agent-v1.2.3" bad="tags/v1.2.3" ;;
  *)
    finding "$where: cannot tell which one workflow this identity names: $pattern"
    continue
    ;;
  esac
  for ref in $good; do
    grep -qE -- "$pattern" <<<"$base/$wf@refs/$ref" ||
      finding "$where: refuses a release $wf signs on refs/$ref"
  done
  for ref in $bad heads/evil heads/mainx tags/x; do
    if grep -qE -- "$pattern" <<<"$base/$wf@refs/$ref"; then
      finding "$where: accepts $wf signing on refs/$ref; anchor the pattern to the signing refs"
    fi
  done
done <<<"$hits"

[ "$found" -gt 0 ] || finding "found no verification identity at all, so nothing was checked"
[ "$fail" -eq 0 ] && echo "check-release-identities: ok ($found identities name their signing refs)"
exit "$fail"
