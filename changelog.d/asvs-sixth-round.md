### Added

- **Sign everyone out.** The Sessions page ends every session of the
  organization at once, for use in an incident (`DELETE /api/v1/sessions`).
- After a second factor is added or removed, the profile page offers to sign
  out everywhere.

### Security

- Ending one session stops the access tokens issued in it at once, not when
  they expire.
- `REQUIRE_DEVICE_TRUST_FOR_CLIENTLESS` holds for passkey, QR, link, social and
  single sign-on, not only for a password.
- A new password for an LDAP or Active Directory account is checked against
  common, breached and personal words too; its length stays the directory's to
  rule. The organization's name and mail domain count as personal words.
- A client that registers itself gets the published scopes only.
- Calls that carry a credential to a configured address no longer follow
  redirects: SMS, tickets, SCIM, EDR, SIEM, push, OpenBao, Azure AD and others.
- Encrypted database backups derive their key at a higher cost. Earlier backups
  are still read.
- A remote support connection that sends too many messages is closed, and
  messages without a type are dropped.
- Repeated parameters on sign-out and Entra requests are refused.
- The first request refused by a rate limit is logged, once per window.
- Error answers of the self-heal, EDR, MCP and Ziti routes no longer carry
  internal details; the service logs do.
- The secret of an audit stream webhook is no longer stored: no delivery was
  ever signed with it.

### Changed

- An application stays under Authorized Apps until its access is removed, also
  after its last token has expired. The consent page says so.
- Setting up text-message codes says what their weakness is.

### Upgrade notes

- If an address you configured (an SMS gateway, a ticket system, a SCIM
  endpoint, a SIEM) answers with a redirect, enter the address it redirects to.
- A backup made by this release cannot be read by an earlier one.
