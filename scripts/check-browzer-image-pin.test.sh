#!/usr/bin/env bash
# Self-test for check-browzer-image-pin.sh: the guard must go red on each way a
# BrowZer image can be named without a digest, and green on the tree as it
# stands and on a pinned reference. A guard nobody has watched fail is a guard
# nobody can trust.
set -uo pipefail
cd "$(dirname "$0")/.."

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
fails=0
DIGEST="sha256:f6826da5c2d6b5dc083b0bf80467fb057ebc5248e44fd5dcf440321ff0183f1a"

expect() { # expect <want-exit> <label>
  local want="$1" label="$2" out rc
  out=$(BROWZER_PIN_ROOT="$WORK/tree" ./scripts/check-browzer-image-pin.sh --enforce 2>&1); rc=$?
  if [ "$rc" != "$want" ]; then
    echo "FAIL: $label — exited $rc, expected $want"
    printf '%s\n' "$out" | sed 's/^/    /'
    fails=$((fails+1))
  else
    echo "ok: $label"
  fi
}

# A tree with one compose file that names a BrowZer image as $1.
tree_with() {
  rm -rf "$WORK/tree"
  mkdir -p "$WORK/tree/deployments/docker"
  cat > "$WORK/tree/deployments/docker/docker-compose.yml" <<EOF
services:
  browzer-bootstrapper:
    image: $1
    restart: unless-stopped
  demo-app:
    image: nginx:alpine
EOF
}

# The tree as committed (the guard's own default root, not the fixture).
out=$(./scripts/check-browzer-image-pin.sh --enforce 2>&1); rc=$?
if [ "$rc" != 0 ]; then
  echo "FAIL: the tree as committed is refused — exited $rc"
  printf '%s\n' "$out" | sed 's/^/    /'
  fails=$((fails+1))
else
  echo "ok: the tree as committed passes"
fi

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper@$DIGEST"
expect 0 "a BrowZer image pinned by digest passes"

tree_with "\"ghcr.io/openziti/ziti-browzer-bootstrapper@$DIGEST\""
expect 0 "a quoted digest-pinned BrowZer image passes"

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper:latest"
expect 1 "a BrowZer image on :latest is caught"

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper:latest@$DIGEST"
expect 1 "a BrowZer image with a digest but also :latest is caught"

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper"
expect 1 "a BrowZer image with no tag and no digest is caught"

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper:0.39.1"
expect 1 "a BrowZer image on a version tag without a digest is caught"

tree_with "ghcr.io/openziti/ziti-browzer-bootstrapper@sha256:abc"
expect 1 "a BrowZer digest that is not a full sha256 is caught"

echo
if [ "$fails" -gt 0 ]; then
  echo "check-browzer-image-pin.test: $fails failure(s)"
  exit 1
fi
echo "check-browzer-image-pin.test: all cases behave"
