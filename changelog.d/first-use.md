### Added

- **A person's password can be set from the console.** Add User takes a temporary password, and
  Set Password in the user's row menu gives a new one. The person changes it at the next sign-in.
- **Access to a privileged connection is managed in the console.** "Manage access" on an entry
  gives a user, a group or a role permission to see it, open sessions, reveal its secret or change
  it, until a time you choose. Until now this needed the API.
- **Guides for a first web application, a first server and first single sign-on**, a page on who
  OpenIDX is for, and a comparison with Keycloak, Teleport, NetBird and OpenZiti.
- `RECORDINGS_ENCRYPTION_KEYS` and `RECORDINGS_ENCRYPTION_ACTIVE_KEY_ID` are read from the
  environment, so the recording key can be rotated.

### Changed

- **My Apps & Network offers what a click would do.** An entry a person may only see leads to the
  Access Requests page; one that waits for approval says so; an approved one connects. Connect also
  opens web-site entries and shows OpenIDX's own page when a session cannot start.
- **Registering an application shows its client secret, once.** It used to need a regeneration.
- The audit retention page says that its rules are recorded and not applied yet.

### Security

- **Recordings of privileged sessions are sealed and expire without a remote-support store.** Both
  used to start only when `RECORDINGS_STORAGE_PATH` or the S3 settings were present. The Helm
  chart, `lite-up.sh` and `generate-secrets.sh` now generate `RECORDINGS_ENCRYPTION_KEY`.
- A retention period that cannot be read keeps the recording instead of applying the default.

### Fixed

- **Recordings work on the lite install and with the PAM broker overlay.** guacd could not write to
  the shared volume, and on the lite install access-service had no such volume.

### Upgrade notes

- **Back up the recording key.** The Helm upgrade adds `RECORDINGS_ENCRYPTION_KEY` to
  `<release>-generated-keys`; recordings already on disk are sealed with it. With
  `externalSecrets.enabled` and `pamBroker.enabled`, add `recordings-encryption-key` to the store
  first.
- With the PAM broker overlay on Compose, add `RECORDINGS_ENCRYPTION_KEY` (`openssl rand -base64
  32`) to `.env`. Without it recordings stay unencrypted, and access-service logs a warning.
- **A retention period you set for an organization now takes effect** on brokered recordings where
  remote support has no store: older ones are removed within an hour of the upgrade, except those
  under a legal hold. Where no period was ever set, nothing is removed.
