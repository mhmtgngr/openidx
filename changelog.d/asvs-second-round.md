### Security
- **A sign-in with another provider ends in the browser that started it.** The
  callback of social sign-in, single sign-on and account linking asks for a
  cookie set when the flow began, so an address someone else prepared signs
  nobody in and links nothing.
- **One push approval is one sign-in.** It could be used again until it expired.
  The request is now also stored in the organization it was made in, not always
  in the default one.
- **An exclusive entry goes to one person** when two ask at the same moment.
- **Sockets of remote support and of the terminal** open only from pages of this
  site or of `CORS_ALLOWED_ORIGINS`, and a message is at most 1 MiB.
- **access-service answers only listed origins.** It allowed every page to read
  its answers.
- **Accepting an invitation holds the password to the policy**, and the minimum
  of eight counts characters, not bytes.
- **A closed account cannot be reopened by its owner** with a token still held.
- **SMS and email codes have at least six digits.**
- **`GEOIP_SERVICE_URL` is used for the country restriction and sign-in risk
  too**, in place of ip-api.com. A failed lookup is no longer kept for a day,
  and a sign-in the restriction could not judge is logged as a warning.
- **The edge's access logs leave query strings out.** Sign-in links and codes
  were written there.
- **Old backup codes no longer work.** Codes issued before they were hashed with
  bcrypt were stored in a form that can be read back. Migration 278 removes the
  unused ones.
- The SSF receiver takes only security event tokens, a logout or event token
  ends no session, SMS text is escaped in NetGSM requests, and a published
  path's characters are literal in generated nginx rules.

### Upgrade notes
- If the console and access-service are on different origins, name the console's
  in `CORS_ALLOWED_ORIGINS`. Account linking needs both on one origin.
- An installation set to four-digit codes sends six.
- A security event transmitter must type its tokens `secevent+jwt`, as the
  Shared Signals specification asks.
- Migration 278 (`drop_unsalted_backup_codes`) cannot be undone. People who still
  hold codes from before the change make a new set on their profile page.
