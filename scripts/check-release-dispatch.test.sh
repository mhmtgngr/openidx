#!/usr/bin/env bash
# Self-test for check-release-dispatch.sh.
#
# The guard's whole value is that it goes red on the asymmetry it was written
# for, so each case below removes exactly one half of the dispatch path and
# asserts the guard notices. A guard nobody has seen fail is a guard nobody
# should trust.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUARD="$ROOT/scripts/check-release-dispatch.sh"

pass=0; fail=0
expect() { # expect <ok|red> <name> ; workflow dir already staged in $WD
  local want="$1" name="$2" out rc
  out="$(OPENIDX_WORKFLOW_DIR="$WD" bash "$GUARD" 2>&1)"; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then
    echo "  ok   $name"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$rc, wanted $want)"; echo "$out" | sed 's/^/       /'; fail=$((fail+1))
  fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

stage() { # stage a pristine copy of the real workflows
  WD="$TMP/wf"; rm -rf "$WD"; mkdir -p "$WD"
  cp "$ROOT/.github/workflows/release.yml" "$ROOT/.github/workflows/docker.yml" \
     "$ROOT/.github/workflows/client-mobile-release.yml" "$WD/"
}

# The tree as it stands must pass, or every red case below proves nothing.
stage
expect ok "the real workflows hold both paths together"

# 1. release.yml stops being dispatchable at all.
stage
sed -i 's/^  workflow_dispatch:$/  # removed/' "$WD/release.yml"
expect red "release.yml not dispatchable"

# 2. The version resolves from the ref only — dispatch would release nothing.
stage
sed -i "s/inputs.version || github.ref_name/github.ref_name/" "$WD/release.yml"
expect red "version read from the ref only"

# 3. The dispatched version goes unvalidated.
stage
sed -i 's/Validate version input/Trust the caller/' "$WD/release.yml"
expect red "dispatched version unvalidated"

# 3b. A dispatch from any branch, or over a published version, is released.
stage
sed -i '/scripts\/release-dispatch-allowed.sh/d' "$WD/release.yml"
expect red "dispatched ref and tag unchecked"

# 4. The hand-off is dropped — this is the gap the guard exists for.
stage
sed -i 's/gh workflow run docker.yml/echo skip/' "$WD/release.yml"
expect red "release.yml no longer starts docker.yml"

# 4b. The hand-off is there but carries no version.
stage
sed -i 's/-f version=/-f novalue=/' "$WD/release.yml"
expect red "hand-off passes no version"

# 4c. …and without actions: write it could not start anything anyway.
stage
sed -i 's/actions: write/actions: read/' "$WD/release.yml"
expect red "hand-off lacks actions: write"

# 4d. The hand-off starts docker.yml on the branch rather than the tag: the
#     shape v1.40.0 was released in, its images built from the next merge.
stage
sed -i 's/gh workflow run docker.yml --ref "$RELEASE_VERSION"/gh workflow run docker.yml --ref "$TARGET_REF"/' "$WD/release.yml"
expect red "docker.yml hand-off on the branch, not the tag"

# 5. docker.yml regresses to stamping on pushed tags only. This is the shape
#    the repository actually had before the dispatch path was completed.
stage
python3 - "$WD/docker.yml" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
s = re.sub(
    r"    if: >-\n.*?\(github\.event_name == 'workflow_dispatch' && inputs\.version != ''\)\n",
    "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n",
    s, flags=re.S)
open(p, 'w').write(s)
PY
expect red "docker.yml stamps on pushed tags only"

# 6. docker.yml stops accepting a version.
stage
sed -i 's/^      version:$/      unused:/' "$WD/docker.yml"
expect red "docker.yml takes no version input"

# 7. The names are decided somewhere else than scripts/release-tags.sh.
stage
sed -i 's#scripts/release-tags.sh "$VERSION"#echo "$VERSION"#' "$WD/docker.yml"
expect red "docker.yml makes up its own version tags"
stage
sed -i 's/^            type=ref,event=branch$/&\n            type=semver,pattern={{major}}/' "$WD/docker.yml"
expect red "metadata-action stamps the major tag as well"
stage
sed -i '/flavor: latest=false/d' "$WD/docker.yml"
expect red "a release tag moves latest"
stage
sed -i '/make_latest:/d' "$WD/client-mobile-release.yml"
expect red "the mobile workflow makes a candidate the latest release"
stage
sed -i '/prerelease: /d' "$WD/release.yml"
expect red "a candidate is not marked as one"
stage
sed -i 's#scripts/release-notes.sh "$RELEASE_VERSION"#echo#' "$WD/release.yml"
expect red "a release goes out without its notes"

# 7b. A tag's images are built from that tag, and every built image is tagged.
stage
sed -i 's#"$GITHUB_REF" != "refs/tags/$VERSION"#-z "$VERSION"#' "$WD/docker.yml"
expect red "a version is stamped from a run that is not on its tag"
stage
sed -i 's/imagetools create "${names\[@\]}" "$IMAGE_PREFIX\/$service:from-$VERSION"/imagetools create "${names[@]}" "$IMAGE_PREFIX\/$service:$SHA"/' "$WD/docker.yml"
expect red "the re-tag takes :<sha>, which a build of main also pushes"
stage
sed -i '/type=raw,value=from-/d' "$WD/docker.yml"
expect red "the tag's build pushes no name of its own"
stage
sed -i '0,/for service in $services; do/s//for service in identity-service tools; do/' "$WD/docker.yml"
expect red "a step lists the images by hand"

# 8. The mobile hand-off is dropped: the shape v1.36.0 was released in.
stage
sed -i 's/gh workflow run client-mobile-release.yml/echo skip/' "$WD/release.yml"
expect red "release.yml no longer starts client-mobile-release.yml"

# 8b. The mobile workflow stops accepting a dispatch.
stage
sed -i 's/^  workflow_dispatch:$/  # removed/' "$WD/client-mobile-release.yml"
expect red "client-mobile-release.yml not dispatchable"

# 8c. Its uploads gate on the push event instead of the tag ref: a dispatch on
#     the tag would build both artifacts and attach neither.
stage
sed -i "s#if: startsWith(github.ref, 'refs/tags/')#if: github.event_name == 'push'#" "$WD/client-mobile-release.yml"
expect red "mobile uploads gate on the push event"

echo "check-release-dispatch.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
