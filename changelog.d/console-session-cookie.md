### Security

- **The admin console no longer keeps tokens in `localStorage`** (#965). The
  access token is in memory. The refresh token is in an `HttpOnly`,
  `SameSite=Strict` cookie that only the new `/oauth/console/token` reads, and
  that endpoint answers only the console's own origin.
- `/oauth/token` no longer issues a refresh token to the `admin-console`
  client.

### Fixed

- The console renews its access token while it is in use. It never asked for a
  refresh token, so an administrator was signed out after an hour of work.
- The audit log's CSV export stopped at 10,000 events without saying so, and the
  console saved the file as one quoted line. An export now holds up to 100,000
  events, and the console says when it is not the whole answer.
- A person with no role was signed out of the console by every page reload.
- `super_admin` sees the Self-Heal panel on the system health page.

### Upgrade notes

- Everybody signed in to the console signs in once more after the upgrade.
- A console served from another origin than the OAuth service needs that origin
  in `OAUTH_LOGIN_URL` or `CORS_ALLOWED_ORIGINS`, and must be on the same site.
- Automation that used the `admin-console` client for refresh tokens needs a
  client of its own.
