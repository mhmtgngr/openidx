### Security
- **A disabled account cannot finish a sign-in by any route.** Social and
  single sign-on, magic links, QR sign-in and the device flow now check the
  account like the refresh of a token does, and so does the exchange of a code.
- **An approved QR sign-in works once**, and only until its time is over.
- **An application that holds a secret must prove itself.** Applications of the
  types `web` and `service` can no longer exchange a code with neither their
  secret nor PKCE, or with a wrong secret. The device flow requires the secret.
- **A dual-control approval opens a credential once**, also when two requests
  arrive together.
- **A SAML message is limited to 1 MiB once decompressed.**
- **Production Compose: Guacamole's `guacadmin` gets the generated
  `GUACAMOLE_ADMIN_PASSWORD`** before Guacamole starts. Until now it kept the
  password of Guacamole's own schema.
- **Passkey and QR sign-in answer to the MFA policy and the risk decision**, as
  the password sign-in does. A passkey that checked a PIN or biometric counts as
  two factors; one that only proved possession counts as one.
- **Single sign-on and the native sign-in refuse scopes the application is not
  registered for**, and single sign-on and magic links stop at the consent
  screen when the application asks for one.
- **Every API refuses a revoked access token.** Signing out, a password reset or
  disabling an account ended a token only where it was introspected; the
  management APIs accepted it until it expired.

### Upgrade notes
- The management APIs now read the revocation Redis on each request with an
  access token and answer 503 while it is unreachable.
- A user with a second factor who signs in by QR code is now asked for it. A
  user whose only factor is a security key without a PIN signs in with the
  password and the key, not with the key alone.
- An application of type `web` or `service` that sends neither its secret nor
  PKCE when it exchanges a code is refused with `invalid_client`. Send either.
- With `--profile ziti`, sign in to Guacamole as `guacadmin` with the value of
  `GUACAMOLE_ADMIN_PASSWORD` in `.env` after this upgrade.
