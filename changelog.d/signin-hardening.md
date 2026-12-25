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

### Upgrade notes
- An application of type `web` or `service` that sends neither its secret nor
  PKCE when it exchanges a code is refused with `invalid_client`. Send either.
- With `--profile ziti`, sign in to Guacamole as `guacadmin` with the value of
  `GUACAMOLE_ADMIN_PASSWORD` in `.env` after this upgrade.
