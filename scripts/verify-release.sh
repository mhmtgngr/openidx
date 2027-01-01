#!/usr/bin/env bash
# Checks that a published release is what its version says: renders the published
# chart, pulls every OpenIDX image it names, on amd64 and arm64, and looks inside.
#
#   scripts/verify-release.sh v1.54.0 [--signatures]
#
#   chart     it exists under the release's version and renders
#   images    each exists for both platforms, was built from the release's
#             commit, and its programs are built for that platform and carry
#             this version
#   --signatures  chart and images are signed by this repository's workflows
#             (releases before image signing fail this)
#
# Needs docker, helm, file and git; with --signatures also cosign. Nothing is run.
set -euo pipefail

version="${1:?a release, e.g. v1.54.0}"
signatures="${2:-}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.].+)?$ ]] || { echo "expected vX.Y.Z, got '$version'" >&2; exit 64; }
repository="${GITHUB_REPOSITORY:-mhmtgngr/openidx}"
registry="ghcr.io/$repository"
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
container=""
cleanup() {
  [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failed=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; failed=1; }

commit="$(git rev-parse --verify --quiet "refs/tags/$version^{commit}")" ||
  { echo "the tag $version is not in this clone" >&2; exit 1; }

echo "== chart ${version#v}"
helm pull "oci://$registry/charts/openidx" --version "${version#v}" --untar --untardir "$work" >/dev/null 2>"$work/log" ||
  { cat "$work/log"; echo "the chart is not published"; exit 1; }
# Every optional part that has an image of ours. Throwaway values: the chart
# refuses to render without its passwords.
helm template openidx "$work/openidx" \
  --set config.oauthIssuer=https://auth.example.com \
  --set config.accessProxyDomain=access.example.com \
  --set config.vaultKek=0123456789abcdef0123456789abcdef \
  --set secrets.postgresPassword=verify-release-1 --set secrets.redisPassword=verify-release-2 \
  --set secrets.encryptionKey=0123456789abcdef0123456789abcdef \
  --set global.environment=development \
  --set backup.enabled=true --set migrations.enabled=true >"$work/rendered.yaml" 2>"$work/log" ||
  { cat "$work/log"; echo "the chart does not render"; exit 1; }
ok "published, and renders"

mapfile -t images < <(grep -oE "$registry/[a-z-]+:[A-Za-z0-9._-]+" "$work/rendered.yaml" | sort -u)
[ "${#images[@]}" -gt 5 ] || { echo "the chart names only ${#images[@]} of our images"; exit 1; }
# The chart leaves these off by default; a release publishes them all the same.
for name in event-relay verify-service; do
  grep -q "/$name:" <<<"${images[*]}" || images+=("$registry/$name:$version")
done

# Each pattern ends in the refs its workflow signs on. Without them a signature
# made by the same workflow on any branch would pass.
chart_signed_by="^https://github.com/$repository/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$"
image_signed_by="^https://github.com/$repository/\.github/workflows/docker\.yml@refs/tags/v.*$"
signed() { # signed <identity pattern> <artifact>
  cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp "$1" "$2" >/dev/null 2>&1
}
if [ "$signatures" = --signatures ]; then
  if signed "$chart_signed_by" "$registry/charts/openidx:${version#v}"; then ok "the chart is signed"; else bad "the chart is not signed by this repository"; fi
fi

for image in "${images[@]}"; do
  echo "== ${image#"$registry/"}"
  case "${image##*:}" in
  "$version" | "${version#v}") ;;
  *) bad "the chart asks for ${image##*:}, not for $version" ;;
  esac
  if [ "$signatures" = --signatures ]; then
    if signed "$image_signed_by" "$image"; then ok "signed"; else bad "not signed by this repository"; fi
  fi
  for arch in amd64 arm64; do
    if ! docker pull --quiet --platform "linux/$arch" "$image" >/dev/null 2>"$work/log"; then
      bad "$arch: $(tail -1 "$work/log" | cut -c1-150)"
      continue
    fi
    built="$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")"
    if [ "$built" = "$commit" ]; then ok "$arch: built from $version"; else bad "$arch: built from ${built:-an unnamed commit}, not from $version ($commit)"; fi

    container="$(docker create --platform "linux/$arch" "$image")"
    rm -rf "$work/app"
    # The console has no program of its own, only files for nginx.
    if docker cp --quiet "$container:/app" "$work/app" >/dev/null 2>&1; then
      for program in "$work"/app/{service,migrate,backup}; do
        [ -f "$program" ] || continue
        case "$arch $(file --brief "$program")" in
        amd64*x86-64* | arm64*aarch64*) ok "$arch: ${program##*/} is built for $arch" ;;
        *) bad "$arch: ${program##*/} is $(file --brief "$program" | cut -d, -f2)" ;;
        esac
        if grep -qaF "$version" "$program"; then ok "$arch: ${program##*/} says $version"; else bad "$arch: ${program##*/} does not carry $version"; fi
      done
    fi
    docker rm -f "$container" >/dev/null
    container=""
    docker image rm -f "$image" >/dev/null 2>&1 || true
  done
done

[ "$failed" = 0 ] || { echo "$version is not what it says."; exit 1; }
echo "$version is what it says."
