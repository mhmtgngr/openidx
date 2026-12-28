### Security

- **A new installation asks administrators for a second factor.** Compose and the
  chart add an MFA policy for the `admin` and `super_admin` roles: an authenticator
  app, a passkey or a push device, within 72 hours of the first sign-in. An
  existing installation gets no policy; add one under MFA Management.
- **An administrator's account is never linked to an identity provider by email**,
  also with `link_by_email` on.
- **Production Compose checks PostgreSQL's certificate.** It now comes from the
  internal CA, and services, migrations and backups connect with `verify-full`.
- **Sign-in addresses are no longer sent to ip-api.com.** Without
  `GEOIP_SERVICE_URL` no address is looked up.

### Added

- **MFA policies can be scoped to roles.**

### Upgrade notes

- **If you block sign-ins by country, set `GEOIP_SERVICE_URL` before you update.**
  Without it the list blocks nobody. `http://ip-api.com/json` keeps the earlier
  behaviour, over plain HTTP.
- With production Compose, set `DATABASE_SSL_MODE=verify-full` in `.env`; `require`
  keeps working. PostgreSQL restarts with its new certificate. The `pg_certs`
  volume is no longer used.
- An administrator who should sign in through an identity provider signs in with it
  once before the role is granted. Accounts already linked are not affected.
