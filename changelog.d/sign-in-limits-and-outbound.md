### Security
- **The concurrent-session limit holds for every sign-in.** Only a sign-in with
  a password and nothing else was counted. A second factor, a passkey, a QR
  code, a sign-in link, social and single sign-on now are too. When the oldest
  session is retired, as many end as it takes to get under the limit. Signing in
  again in the same browser takes no new place.
- **The sign-in page shows the sessions to choose from** when the limit is set to
  ask. The question was answered by the server and never drawn.
- **A social sign-in without an email address is refused.** All of them were
  given the same account. An address the provider has not verified no longer
  counts as verified, and admits nobody to a provider limited to some domains or
  to a partner organization.
- **Single sign-on links to an existing account by email only when that account
  has verified the address**, or when the provider has `link_by_email`.
- **More addresses an administrator types in are checked before they are
  called.** Social providers' endpoints, SSF key sets and a BambooHR base URL
  reach public addresses only. Applications' logout endpoints, SMS webhooks, EDR
  consoles and MCP servers may be private, never this host, a link-local address
  or the platform's own stores.

### Upgrade notes
- People over the session limit lose their oldest sessions at their next
  sign-in. The default is ten; the Security tab sets it.
- Accounts created by hand have an unverified address. Their first single
  sign-on is refused until it is verified or the provider has `link_by_email`.
  Accounts from a directory, and accounts already linked, are not affected.
- If a social provider is on your own network, or a logout endpoint, SMS webhook,
  EDR console or MCP server is on a loopback address, name it in
  `OIDX_OUTBOUND_ALLOWLIST`.
