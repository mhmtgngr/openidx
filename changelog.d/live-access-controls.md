### Security
- **Live broker sessions belong to one organization.** Listing, ending and
  sharing a live Guacamole session now reaches only the sessions OpenIDX
  recorded for the caller's organization. A connection with no record, or one
  two organizations claim, is left to an install administrator.
- **A session marked ended is over.** Ending a privileged session marks it
  ended only once the broker has cut it, and a connection opened after its
  session ended is cut by the next sweep. The kill switch, grant expiry, a
  reach change and deleting an entry cut before they record. People who share
  one broker connection end together, so nobody can stay connected behind
  someone else's session.
- **No fallback to the broker's administrator account.** With
  `GUACAMOLE_PER_USER_IDENTITIES=true`, a launch whose own broker account
  cannot be set up is refused instead of using the shared one.
- **A fresh second factor for the browser terminal**, as for every other
  privileged launch.
- **An approval is spent once**, also when several requests arrive together,
  for privileged sessions and for MCP tool calls. An approval whose launch fails
  before a session exists is given back.
- **A revoked or retired device stays that way.** The grace-period sweep no
  longer turns it into a suspended one, and migration 292 sets back the devices
  it can prove were changed.
- **A push approval proves the phone.** Each phone is given its own secret when
  it registers. Step-up, `acr_values`, the Entra external method and passwordless
  phone sign-in accept only an approval that carries it, so an access token alone
  can no longer raise and approve its own challenge.

### Upgrade notes
- Migrations 292 to 294 run as usual and need no manual step.
- Release the updated mobile app with this server. Phones that registered
  earlier still approve password and federated sign-ins, but count as step-up
  only after the updated app registers them again, which asks for the account
  password once.
- With `STEPUP_GATE=enforce`, give administrators whose only second factor is a
  phone an authenticator app or a passkey before upgrading. Accounts without a
  local password need the recovery described in the operator guide.
- On the shared broker account, `POST /pam/sessions/{id}/end` answers
  `409 session_shared` while another person has a session on the same connection,
  and a forced end ends both. `GUACAMOLE_PER_USER_IDENTITIES=true` keeps people
  apart.
- Changing an entry's reach or deleting it ends its live sessions first, and
  answers `502 session_not_ended` if the broker cannot cut one.
- With per-user identities, a platform administrator working in another
  organization is refused a launch there (`broker_identity_other_organization`).
- Broker accounts are now named `openidx-<broker>-<user id>`. Existing ones keep
  their names unless their password no longer works.
