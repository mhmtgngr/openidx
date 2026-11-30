### Added
- **"Why can't I connect?" names the security checks a device failed.** A
  `POSTURE_FAIL` cause now carries `details`: each failed check by type
  (antivirus, firewall, disk encryption, OS version, …) and whether it blocks
  access (`blocking`, a critical check) or starts the grace period (`grace`, a
  high one). The list comes from the server's own record of the device's
  newest unexpired result per check, only for checks the server acted on, and
  only for the person's own device. The console words each check and what to
  do about it (en/tr); a check this build has no words for is listed as
  "another security check". Thresholds, expected services and the device's own
  messages are never shown.
