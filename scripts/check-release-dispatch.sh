#!/usr/bin/env bash
# Guard: the dispatched release must publish everything the tagged release does.
#
# WHY: a release is cut two ways. Pushing a `vX.Y.Z` tag starts release.yml
# (binaries, GitHub Release, signed checksums, signed Helm chart) AND docker.yml
# (multi-arch images, then the release-tag job stamping X.Y.Z / X.Y / X /
# stable onto them). The second way is `workflow_dispatch`, which exists
# because some environments cannot push a tag ref at all -- a branch-scoped git
# credential answers HTTP 403 for refs/tags/*, and that is not a bug to route
# around, it is the session's write scope.
#
# The trap is that these two ways are NOT symmetric by default. On the dispatch
# path the tag is created by action-gh-release using GITHUB_TOKEN, and GitHub
# deliberately starts no workflow from a token-created push. So docker.yml
# never fires, and the dispatch publishes a release whose images still carry
# only their :sha tag -- exactly the "release whose version tags do not exist"
# that docker.yml's own retag job is commented against. It looks like a full
# release from the outside. That is this repository's organising defect class,
# arriving through the release door.
#
# So the two paths have to be held together:
#   1. release.yml is dispatchable and takes a version,
#   2. it resolves the version from EITHER trigger, not just the ref,
#   3. it validates a dispatched version rather than trusting the input,
#   4. on dispatch it hands off to docker.yml, on the tag it created (on the
#      branch, the images are built from wherever the branch has moved to:
#      v1.40.0's were built from the merge after the tagged commit), and
#   5. docker.yml's stamping job is actually reachable from that hand-off,
#   6. …and the names come from scripts/release-tags.sh on both paths,
#   7. and it hands off to client-mobile-release.yml on the tag it created,
#      which must be dispatchable and gate its uploads on the tag ref, not the
#      event. The same asymmetry one workflow over: v1.36.0 (2026-09-18) was
#      published by dispatch with binaries and a signed chart and no APK or
#      IPA, while the two releases before it had both.
#
# Miss any of 4 to 7 and the asymmetry is back, silently. This checks them all.
#
# Usage: check-release-dispatch.sh [--enforce]
#   --enforce  exit non-zero on a finding (the CI mode; the default too)
#
# OPENIDX_WORKFLOW_DIR overrides the workflow directory (used by the .test.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="${OPENIDX_WORKFLOW_DIR:-$ROOT/.github/workflows}"

fail=0
finding() {
  printf 'check-release-dispatch: %s\n' "$1" >&2
  fail=1
}

release="$DIR/release.yml"
docker="$DIR/docker.yml"
mobile="$DIR/client-mobile-release.yml"

for f in "$release" "$docker" "$mobile"; do
  if [ ! -f "$f" ]; then
    finding "no workflow at $f"
    exit 1
  fi
done

rbody="$(cat "$release")"
dbody="$(cat "$docker")"
mbody="$(cat "$mobile")"

# 1. release.yml has to be dispatchable, with a version to release.
grep -q 'workflow_dispatch:' <<<"$rbody" ||
  finding "release.yml is not dispatchable, so a session that cannot push tags cannot cut a release"
grep -qE '^ +version:' <<<"$rbody" ||
  finding "release.yml's dispatch takes no version input"

# 2. …and the version has to come from either trigger. A workflow that only
#    reads github.ref_name releases nothing when dispatched.
grep -q "inputs.version || github.ref_name" <<<"$rbody" ||
  finding "release.yml does not resolve the version from both triggers (inputs.version || github.ref_name)"

# 3. A dispatched version is user input; the tag ref was at least a real ref.
grep -q 'Validate version input' <<<"$rbody" ||
  finding "release.yml does not validate the dispatched version before releasing it"

# …and refuse one from another branch, or over a tag that exists.
grep -qE '^ +scripts/release-dispatch-allowed\.sh "\$RELEASE_VERSION"$' <<<"$rbody" ||
  finding "release.yml does not run scripts/release-dispatch-allowed.sh, so any branch can be released, over a published version too"

# 4. The hand-off itself: on dispatch, release.yml must start docker.yml.
grep -q 'gh workflow run docker.yml' <<<"$rbody" ||
  finding "release.yml never starts docker.yml, so a dispatched release leaves the images unstamped"
grep -q 'actions: write' <<<"$rbody" ||
  finding "release.yml lacks the actions: write permission its docker.yml hand-off needs"
grep -q -- '-f version=' <<<"$rbody" ||
  finding "release.yml's docker.yml hand-off passes no version, so there is nothing to stamp"
# …and it has to start docker.yml ON THE TAG. docker.yml builds the commit its
# ref names, so a hand-off on the branch the release was dispatched from builds
# whatever that branch points at by then: v1.40.0's images were built from the
# merge after the tagged commit, and carried a sha as their VERSION.
grep -q 'gh workflow run docker.yml --ref "\$RELEASE_VERSION"' <<<"$rbody" ||
  finding "release.yml's docker.yml hand-off is not on the release tag, so the images are built from wherever the branch has moved to, not from the released commit"

# 5. …and docker.yml has to accept it. A hand-off into a job gated on
#    event_name == 'push' is a hand-off into a skipped job.
grep -qE "^ +version:" <<<"$dbody" ||
  finding "docker.yml's dispatch takes no version input, so release.yml's hand-off is dropped"
if grep -qE "if: github\.event_name == 'push' && startsWith\(github\.ref, 'refs/tags/v'\)$" <<<"$dbody"; then
  finding "docker.yml's release-tag job still runs on pushed tags only; a dispatched release would skip it"
fi
grep -q "github.event_name == 'workflow_dispatch' && inputs.version != ''" <<<"$dbody" ||
  finding "docker.yml's release-tag job is not reachable from a dispatch carrying a version"

# 6. …and the names have to come from scripts/release-tags.sh, on every path.
#    It gives both spellings (2.0.0 is the one RELEASING.md tells consumers to
#    pull) and keeps a candidate, or a fix on an older line, off `stable`, `2`
#    and GitHub's "latest". A second place that decides them, such as
#    metadata-action's type=semver, moves `2` back when v2.0.5 follows v2.1.0.
grep -q 'scripts/release-tags.sh "\$VERSION"' <<<"$dbody" ||
  finding "docker.yml does not take the version tags from scripts/release-tags.sh"
if grep -qE '^ +type=semver|^ +--tag .*:(stable|latest)' <<<"$dbody"; then
  finding "docker.yml stamps a version tag outside scripts/release-tags.sh, which a candidate or an older line's fix would move"
fi
grep -q 'flavor: latest=false' <<<"$dbody" ||
  finding "docker.yml lets metadata-action move 'latest' to a tag; it follows main"
for body in "$rbody" "$mbody"; do
  if [ "$(grep -c 'uses: softprops/action-gh-release' <<<"$body")" != "$(grep -cE '^ +make_latest: \$\{\{ steps\.' <<<"$body")" ] ||
    [ "$(grep -c 'uses: softprops/action-gh-release' <<<"$body")" != "$(grep -cE '^ +prerelease: \$\{\{' <<<"$body")" ]; then
    finding "a step writes the GitHub Release without saying whether it is a candidate and whether it is the latest"
  fi
done
grep -q 'scripts/release-notes.sh "\$RELEASE_VERSION"' <<<"$rbody" ||
  finding "release.yml does not run scripts/release-notes.sh, so a release without notes or an upgrade page goes out"

# …and what gets the names has to be what the tag built: a run on the tag, its
#    own :from-<tag> manifests, for every image in the build matrix.
grep -q '"\$GITHUB_REF" != "refs/tags/\$VERSION"' <<<"$dbody" ||
  finding "docker.yml stamps a version on a run that is not on that version's tag"
grep -q 'type=raw,value=from-\${{ github.ref_name }}' <<<"$dbody" &&
  grep -q 'imagetools create .*\$service:from-\$VERSION"' <<<"$dbody" ||
  finding "docker.yml does not re-tag the images the tag's own build pushed"
if [ "$(grep -c 'services="$(scripts/image-services.sh)"' <<<"$dbody")" != 2 ] ||
  grep -qE '^ +for service in [a-z]' <<<"$dbody"; then
  finding "docker.yml's signing and re-tag steps do not both take their images from the build matrix (scripts/image-services.sh)"
fi

# 7. The mobile artifacts. client-mobile-release.yml attaches the APK and the
#    IPA on a pushed tag; the dispatch path's token-created tag starts it no
#    more than it starts docker.yml. So release.yml has to dispatch it ON the
#    tag (the ref its upload steps gate on), the workflow has to accept a
#    dispatch, and those gates have to stay on the ref, not the event name:
#    `if: github.event_name == 'push'` would build on the dispatch and attach
#    nothing, which is a green run with an empty release.
grep -q 'gh workflow run client-mobile-release.yml --ref "\$RELEASE_VERSION"' <<<"$rbody" ||
  finding "release.yml never starts client-mobile-release.yml on the tag, so a dispatched release ships no APK or IPA"
grep -q 'workflow_dispatch:' <<<"$mbody" ||
  finding "client-mobile-release.yml is not dispatchable, so release.yml's hand-off is dropped"
grep -q "startsWith(github.ref, 'refs/tags/')" <<<"$mbody" ||
  finding "client-mobile-release.yml's upload steps no longer gate on the tag ref; a dispatch on the tag would attach nothing"
if grep -q "github.event_name == 'push'" <<<"$mbody"; then
  finding "client-mobile-release.yml gates on the push event; a dispatched release would build the artifacts and attach none"
fi

if [ "$fail" -eq 0 ]; then
  echo "check-release-dispatch: ok — the dispatched release stamps images and attaches the mobile artifacts like the tagged one"
fi
exit "$fail"
