### Added

- Agent Fleet shows whether each device key is held in a TPM 2.0: verified,
  unverified with the reason, or not available. An administrator names the TPM
  manufacturer certificates to trust; none are built in. This only observes: no
  device or request is refused because of the result.
- Windows devices whose key is in the TPM prove it. Linux keeps its key in a
  file, and existing keys are not replaced, so Linux devices show as unverified
  (TPM present) or not available.
