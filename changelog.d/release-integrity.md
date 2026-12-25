### Added

- The images of a release are signed with keyless cosign, as the chart and the
  binaries are. [How to verify them](https://github.com/mhmtgngr/openidx/blob/main/docs/RELEASING.md).
- After a release, CI checks that the published chart installs that release's
  images, on amd64 and arm64 (`scripts/verify-release.sh`).
