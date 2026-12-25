### Added

- **A release and support policy.** A minor release each month, and v2.0 as the first long-term support release with 12 months of security fixes. It says what stays compatible in the API, the configuration, the database and the Helm chart.
- **An upgrade guide, and a page of notes for each minor and major release,** starting with v2.0. You can upgrade directly from v1.34.0 or later; CI checks it.

### Changed

- The changelog of the releases before v1.53.0 is in `docs/archive/CHANGELOG-1.x.md`.

### Fixed

- A release candidate, or a fix on an older line, no longer moves the image tags `stable`, `2` and `2.0` or GitHub's "latest" release to itself.
- The `latest` image tag follows `main` only. A release tag used to move it as well.
