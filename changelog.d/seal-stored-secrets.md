### Security

- **Authenticator and client secrets are no longer readable in the database.**
  TOTP secrets are sealed with `ENCRYPTION_KEY`, and OAuth client secrets are
  stored as SHA-256 digests. Codes sent by SMS and email are stored as an HMAC
  bound to their challenge instead of a plain digest.
- Spent sign-in links and QR sessions are now deleted. The clean-up existed,
  but nothing ran it.

### Upgrade notes

- Secrets already stored keep working. An hourly job converts them, first an
  hour after the services start, so finish a rolling update within that hour:
  the previous version cannot read converted secrets.
- **Going back to the previous version** after the conversion needs a database
  backup from before it. The previous version cannot check converted
  authenticator or client secrets.
- An OAuth client secret can no longer be read back from the database. A lost
  one has to be regenerated.
- Codes sent by SMS or email just before the update have to be requested again.
