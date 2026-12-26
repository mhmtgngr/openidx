### Security

- **Revoking an application on the profile page forgets the consent.** Its next
  request asks the person again; it was approved without asking.
- **An inbound security event must name this installation** in its `aud`. One the
  same transmitter sent to somebody else was accepted.
- **An application's address must be `http` or `https`.** A `javascript:` or
  `data:` address could be saved and became a link in the portal.
- **The email template preview takes variables and `{{if}}` only.** A template
  could call functions that use up the service's memory.
- **API answers carry `Cache-Control: no-store`**, except the few that are public.
- **The access service refuses an API request larger than 16 MiB.** Uploads to
  published applications and session recordings are not affected.
- An event sent to a syslog or CEF collector is always one line.

### Fixed

- An audit entry whose reason or name contains a quotation mark is stored. The
  entry of a session ended by continuous verification could be lost.
- The report API refuses an unknown report type instead of storing an empty report.

### Upgrade notes

- If `SSF_RECEIVER_ISSUER` is set and that transmitter does not use your OAuth
  issuer as the audience, set `SSF_RECEIVER_AUDIENCE` to the name it uses.
