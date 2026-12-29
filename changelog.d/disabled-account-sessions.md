### Security
- **Disabling an account ends its sessions and refresh tokens on every path**,
  now including the `disable_user` action of a lifecycle workflow and the risk
  engine's account lock. An account edit, offboarding, SCIM deactivation and an
  external account's suspension also revoke the refresh tokens of devices signed
  in with the device flow. An account enabled again signs in again.
- **The browser session of a disabled account is refused** at `/oauth/authorize`
  and when a pending sign-in is resumed.
