# Releasing OpenIDX

OpenIDX follows [Semantic Versioning](https://semver.org): `vMAJOR.MINOR.PATCH`.
A release is cut by pushing a `vX.Y.Z` git tag — everything else is automated.

## Pre-flight

1. `main` is green (Go CI, Frontend CI, Docker Build, Helm, Terraform).
2. All PRs intended for the release are merged.
3. Assemble `CHANGELOG.md` from the fragments:

   ```bash
   scripts/changelog-assemble.sh --dry-run X.Y.Z   # read what will be written
   scripts/changelog-assemble.sh X.Y.Z             # write it (date defaults to today, UTC)
   ```

   Pull requests do not edit `CHANGELOG.md`; each adds `changelog.d/<slug>.md`
   (see `changelog.d/README.md`). The script merges
   every fragment, and anything still written under `[Unreleased]`, into a new
   `## [X.Y.Z] - YYYY-MM-DD` section grouped by heading, moves the
   `[Unreleased]` compare link on and adds the `[X.Y.Z]` one, and deletes the
   fragments. Commit `CHANGELOG.md` and the deleted fragments together with the
   version bump. It refuses a malformed fragment (naming its file and line)
   and a version that already has a section, before writing anything.

   **This is the step that gets skipped.** It was missed on all eight releases
   from v1.28.0 to v1.33.3, so 359 lines of shipped work sat under
   `[Unreleased]` reading as unshipped, and the compare links stopped at
   v1.17.0. If you do only one thing here, do this one. A release whose
   `changelog.d/` still holds fragments after it is tagged has skipped it.
4. A minor or major release has its page, `vX.Y.md` under `docs/docs/releases/`, in the
   navigation of `docs/mkdocs.yml`: what is new, **Before you upgrade**, what may
   stop working. Write it from the fragments' `### Upgrade notes` and check it
   against the code; it becomes the text of the GitHub Release. `release.yml` runs
   `scripts/release-notes.sh` first and stops when the page or the `CHANGELOG.md`
   section is missing, or when `changelog.d/` still holds fragments. Read the
   result: `scripts/release-notes.sh vX.Y.Z`.
5. `VERSION` matches the tag you are about to push, and
   `bash scripts/check-version-sync.sh --enforce` is green — it holds the
   console, the Helm chart's `appVersion`, the Flutter client and the seven
   OpenAPI specs under `api/openapi/` to that number.
6. The lite install pins the release it pulls: set the `OPENIDX_VERSION`
   default in `deployments/docker/docker-compose.lite.yml` (every
   `${OPENIDX_VERSION:-vX.Y.Z}`) and in `docs/GETTING-STARTED.md#lite-install`
   to the tag you are about to push. No guard holds it yet.
7. Re-run the golden-path guides on a fresh lite install of the release
   candidate (`./scripts/lite-up.sh`, with `OPENIDX_VERSION` set to the full
   commit SHA you are about to tag):
   [first single sign-on and second factor](https://github.com/mhmtgngr/openidx/blob/main/docs/docs/guide/first-sso.md) and
   [first server without a VPN](https://github.com/mhmtgngr/openidx/blob/main/docs/docs/guide/first-server.md). Follow every step
   and both checks under **Check that it works**, the refused one too. Fix the
   guide, or the product, before tagging. CI starts the lite install and runs
   `scripts/lite-smoke.sh`; it does not run the guides' steps.

## Cut the release

```bash
git checkout main && git pull
git tag -a vX.Y.Z -m "OpenIDX vX.Y.Z"
git push origin vX.Y.Z
```

### …or without pushing a tag

Some environments cannot push a tag at all: a branch-scoped git credential
answers `HTTP 403` for `refs/tags/*`, and that is the session's write scope
rather than a fault to route around. (The error can arrive disguised — over
HTTP/2 it surfaces as `send-pack: unexpected disconnect while reading sideband
packet`. Re-run with `git -c http.version=HTTP/1.1` to see the 403 itself.)

For those, run **Actions → Release → Run workflow** with the version, or:

```bash
gh workflow run release.yml --ref main -f version=vX.Y.Z
```

The run is refused unless it is on `main` and the tag does not exist yet
(`scripts/release-dispatch-allowed.sh`). Re-running its failed jobs works: a
re-run may find the tag its first attempt created, if that tag is the commit of
the run. To release a version again with a new dispatch, delete the Release and
the tag first.

`release.yml` creates the tag at the chosen commit and then does everything the
tag push would have. **It is not a lesser path**: because a tag created under
`GITHUB_TOKEN` starts no workflow, `release.yml` explicitly hands off to
`docker.yml` so the images still get their `X.Y.Z` / `X.Y` / `X` / `stable`
tags. Without that hand-off a dispatched release would publish binaries and a
chart over images that only ever carried a `:sha` tag — a release whose version
tags do not exist. `scripts/check-release-dispatch.sh` holds the two paths
together in CI, and its `.test.sh` proves it goes red on that exact regression.

The hand-off starts `docker.yml` **on the tag**, not on the branch the release
was dispatched from. `docker.yml` builds the commit its ref names when it starts,
and a branch moves. v1.40.0 was dispatched on `main` at the commit it tags, and
before the release run reached the hand-off, another merge had landed on `main`.
Because the hand-off then ran on the branch, the v1.40.0 images were built from
that later merge, and their `VERSION` build argument was a commit sha. On the tag,
the images are built from exactly the released commit, as on a pushed tag.

A run that is not on the tag of the version it is given stamps nothing: it fails
in `release-tag`. The job signs and re-tags the images the tag's own build
pushed (`:from-vX.Y.Z`), one for each leg of the build matrix
(`scripts/image-services.sh`).

The names are the same on both paths, because one job creates them all: the
`release-tag` job of `docker.yml`, from `scripts/release-tags.sh`, in both
spellings (`2.0.0` and `v2.0.0`).

The mobile artifacts have the same asymmetry and the same answer.
`client-mobile-release.yml` attaches the APK and the IPA on a pushed tag; a
token-created tag starts it no more than it starts `docker.yml`. So the same
job also runs `gh workflow run client-mobile-release.yml --ref vX.Y.Z` on the
tag it just created. This was measured, not reasoned: v1.36.0 (2026-09-18) was
dispatched before that hand-off existed and shipped with binaries and a signed
chart and no mobile artifact; v1.35.0 had both only because a maintainer
dispatched the mobile workflow by hand. `scripts/check-release-dispatch.sh`
holds this hand-off too.

Three consequences worth knowing: the images are stamped by the **docker.yml
run this dispatch starts** and the APK and IPA are attached by the
**client-mobile-release.yml run it starts**, not by the release run itself,
so check both before announcing; and the dispatched version is validated
(`vX.Y.Z`) rather than trusted, because unlike a pushed tag it is free-text
input.

## What the tag triggers (no manual steps)

- **`release.yml`** — runs the test suite, builds version-stamped Linux
  binaries (`-ldflags "-X main.Version=vX.Y.Z -X main.CommitHash=<sha>"`), and
  creates a GitHub Release with the notes and the binaries attached.
  A follow-on job packages the Helm chart (`--version X.Y.Z --app-version
  vX.Y.Z` — the committed `Chart.yaml` version is only the development
  version) and pushes it to `oci://ghcr.io/mhmtgngr/openidx/charts/openidx`,
  cosign-signed by digest.
- **`docker.yml`** — builds multi-arch (amd64/arm64) images, stamps the version
  via the `VERSION` build-arg, and the `release-tag` job re-tags each image
  `ghcr.io/mhmtgngr/openidx/<service>`. The newest release takes `X.Y.Z`,
  `X.Y`, `X`, `vX.Y.Z`, `vX.Y`, `vX` and `stable`; see below for the others.
- **`client-mobile-release.yml`** — builds the mobile client and attaches
  one APK per ABI, `openidx-client-android-<abi>-vX.Y.Z[-debugsigned].apk`
  (`armeabi-v7a`, `arm64-v8a`, `x86_64`), and
  `openidx-client-ios-vX.Y.Z-unsigned.ipa` to the Release. When the upload key
  is configured it also attaches `openidx-client-android-vX.Y.Z.aab` for Google
  Play. The `-debugsigned` suffix and the `-unsigned` name say exactly what
  they say; the workflow's header explains both.
- **`display-equals-enforcement.yml`** — runs the tests that
  `docs/evidence/display-equals-enforcement.md` names against Postgres 16 and
  attaches `display-equals-enforcement-vX.Y.Z.md` to the Release. A test that
  fails, skips or does not run turns the run red. `release.yml` starts it on
  the tag once the Release exists, on both paths: a Release published under
  `GITHUB_TOKEN` starts no workflow by itself.

## Rolling out to cells (off by default)

A release does not deploy itself anywhere until the repository variable
`CELL_ROLLOUT` is `"true"`. With it set, `release.yml` runs the wave from the
global-scale plan (§4.3) after the chart is pushed and signed:

```
release ─┬─ helm-chart ─→ rollout-canary-1 ─→ rollout-eu-1 ─→ rollout-us-1
         └─ …
```

Each cell is one call of `.github/workflows/rollout-cell.yml`, running in the
GitHub environment `cell-<id>` (`cell-canary-1`, `cell-eu-1`, `cell-us-1`).
The environment holds that cell's `KUBECONFIG` (base64 of the kubeconfig
file) and is where a **required reviewer** goes in front of a production
cell — that reviewer is the canary bake until an automated SLO watch between
waves exists. The call is `helm upgrade --install --atomic`, layering
`values-prod.yaml` and then `deployments/kubernetes/cells/<id>.yaml`, which is
the only place a cell's `config.cellId` is set. A cell that does not come up
within the timeout is rolled back, its job fails, and the cells after it are
skipped, not attempted. After the upgrade the job reads `CELL_ID` back out of
the deployed ConfigMap and refuses a cell that does not answer with its own
name.

To add a cell: a values file under `deployments/kubernetes/cells/`, an
environment `cell-<id>` with `KUBECONFIG`, and a job in `release.yml` that
`needs` the cell before it. `scripts/check-release-rollout.sh` holds the
wave's shape: order, gate, atomic upgrade, environment, identity check.

## Verify

- The GitHub Release exists with notes, the binaries, and the signed
  checksums (`SHA256SUMS`, `SHA256SUMS.sig`, `SHA256SUMS.pem`).
- `ghcr.io/mhmtgngr/openidx/identity-service:X.Y.Z` (and the other services)
  are present.
- The chart resolves: `helm show chart
  oci://ghcr.io/mhmtgngr/openidx/charts/openidx --version X.Y.Z`.
- A deployed service reports the version: `GET /health` → `"version":"vX.Y.Z"`.
- The Release carries the APK and the IPA (on the dispatch path, from the
  `client-mobile-release.yml` run the release started).
- The Release carries `display-equals-enforcement-vX.Y.Z.md`, and its last
  line says **Passed**.

### Verifying downloaded binaries (consumers)

!!! note "Signing starts at v1.34.0"

    Cosign signing landed with the project-readiness programme, so **v1.34.0 is
    the first signed release**. Everything from v1.33.3 back has a
    `SHA256SUMS` but no `.sig`/`.pem`, and the recipes below will not verify
    against it — that is expected, not a tampering signal.

The release job signs `SHA256SUMS` with keyless cosign (Sigstore): the
signing certificate is minted from the workflow's GitHub OIDC identity, so
verification proves the checksums were produced by *this repository's
`release.yml`* — no key to distribute or leak. Then the checksum file
vouches for each binary.

The identity ends in the ref the workflow ran on: `main` or a `v*` tag for
`release.yml`, a `v*` tag for `docker.yml`. Keep that ending: a pattern that
stops at `@` accepts a signature made on any branch.

A run on a tag uses the workflow file of the tagged commit, so this holds only
while a repository ruleset restricts who can create `v*` tags, and `main` takes
changes through review.

```sh
cosign verify-blob \
  --certificate SHA256SUMS.pem --signature SHA256SUMS.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/mhmtgngr/openidx/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$' \
  SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

### Verifying the images (consumers)

The images of a release are signed the same way, by `docker.yml`. Releases up to
v1.53.0 have no image signature.

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/mhmtgngr/openidx/\.github/workflows/docker\.yml@refs/tags/v.*$' \
  ghcr.io/mhmtgngr/openidx/identity-service:vX.Y.Z
```

### Verifying a whole release

`verify-release.yml` runs by itself when a release's chart and images are both
published, and by hand for any version. It renders the published chart and checks
that every image it names exists for amd64 and arm64, is signed, was built from
the tagged commit and carries the version. The same check, locally:

```bash
scripts/verify-release.sh vX.Y.Z --signatures
```

### Verifying the Helm chart (consumers)

The chart is an OCI artifact signed with the same workflow identity, so the
verification pin is identical — verify, then install by the same reference:

```sh
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/mhmtgngr/openidx/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)$' \
  ghcr.io/mhmtgngr/openidx/charts/openidx:X.Y.Z
helm install openidx oci://ghcr.io/mhmtgngr/openidx/charts/openidx \
  --version X.Y.Z --namespace openidx --create-namespace \
  -f my-values.yaml
```

`my-values.yaml` holds the install's own settings; the chart refuses to render
without `config.oauthIssuer` (the install's public OAuth URL) and the bundled
datastores' `secrets.*`. See `docs/docs/deployment/kubernetes.md`.

## The Windows agent has its own release

The endpoint agent (MSI, `.deb`, `.rpm`) is versioned on its own line,
`agent-vX.Y.Z`, by `windows-client-build.yml`. A server release does not
release it. Cut it the same two ways:

```bash
git tag agent-vX.Y.Z && git push origin agent-vX.Y.Z
# or, where tags cannot be pushed:
gh workflow run windows-client-build.yml --ref main -f version=X.Y.Z -f release=true
```

Each agent release also replaces the assets of `agent-latest`, the release
channel that installed agents poll for `latest.json` and the install script
downloads `OpenIDX.msi` from. Agent releases never take GitHub's "latest",
which stays with the server line. The published install script carries no
enrollment token: release assets are public, so the operator passes `-Token`.
`agent/packaging/wix/README.md` has the details, and
`scripts/check-agent-release.sh` holds the dispatch path, the channel and the
token-free script.

## Versioning policy

What a version number promises, how often there is a release and how long it is
supported: [the release and support policy](https://github.com/mhmtgngr/openidx/blob/main/docs/docs/deployment/release-policy.md).

## A candidate, and a fix on the LTS line

`scripts/release-tags.sh` decides which names a release takes, and
`docker.yml`, `release.yml` and `client-mobile-release.yml` all ask it:

| Release | Image tags | GitHub "latest" |
|---|---|---|
| `v2.0.0-rc.1` | `2.0.0-rc.1` only | no, marked as a pre-release |
| `v2.1.0`, the newest | `2.1.0`, `2.1`, `2`, `stable` | yes |
| `v2.0.5` after `v2.1.0` | `2.0.5`, `2.0` | no |

**A candidate** is cut from `main` like a release, without assembling the
changelog: `v2.0.0-rc.1`.

**A fix on the LTS line** is made on `main` first. Then create `release/2.0` from
the last `v2.0.x` tag if it does not exist, cherry-pick the fix with its changelog
fragment, assemble the changelog there, tag that commit and push the tag. A
release cannot be dispatched from `release/*`. Copy the new `CHANGELOG.md`
section to `main`.
