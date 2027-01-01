### Security
- **Clientless access asks about the device on every path.** With
  `OPENIDX_REQUIRE_DEVICE_TRUST_FOR_CLIENTLESS`, device trust is judged wherever
  a code is issued: every sign-in method, consent, federation and an existing
  browser session. The device authorization grant refuses the clientless client.
- **A phone is one factor.** Phone and QR sign-in are recorded as such, answer to
  the MFA policy, risk rules and country block, and cannot be completed or
  stepped up by a second push from a phone. A security key that signed someone in
  counts as the second factor only when it verified the person.
- **Changing your own password counts wrong attempts** toward the account
  lockout, and the route has the strict rate limit.
- **Country conditions on published applications are enforced.** The client's
  country is looked up once per address, and a failed lookup never replaces a
  known one.
- **An MCP server can name only an overlay service its organization holds.**
- **A certified revocation holds.** An application revoked in an attestation is
  not given back by a vendor engagement, and the person's overlay identities are
  updated before their open connections are cut. The kill switch cuts the
  connections of the person and of every device of theirs, and a quarantined
  device is not given the person's groups and applications back.
- **Nobody keeps their own access in an access review.** The reviewer's own items
  go to another administrator. The only administrator of an organization may
  decide, and that is audited.
- **Key settings are not quoted in errors.** A malformed `ENCRYPTION_KEYS`,
  `VAULT_KEKS` or `RECORDINGS_ENCRYPTION_KEYS` entry is named by its position.
- **Releases.** A release can be dispatched only from `main` and only for a new
  version, the documented verification identities accept only the refs that sign,
  the agent's signing key is given only to the steps that sign, `nfpm` is checked
  against its checksum, and a channel refresh signs only the newest release.

### Upgrade notes
- With `GEOIP_SERVICE_URL` set, check your `allowed_countries` lists first: they
  now take effect, and a public address whose country cannot be determined is
  refused on those routes and applications.
- If an encryption key entry was ever logged at startup, rotate that key. In
  production, services no longer start with an unusable `ENCRYPTION_KEYS`.
- A person whose only second factor is a phone signs in with their password where
  MFA is required. Give administrators an authenticator app or a passkey.
- An MCP server whose `ziti_service` is not registered in its organization
  answers 502 until it is.
- Applications that an engagement gave back after an attestation revoked them
  before this release are still assigned. Revoke them again.
- `batch-decision` in access reviews reports the reviewer's own items in
  `refused`.
- Use the verification commands in `docs/RELEASING.md`: the identity patterns
  are stricter.
