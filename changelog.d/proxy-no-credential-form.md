### Security
- **The access proxy no longer serves a sign-in form on application hosts.** A password is asked for only on OpenIDX's own login page; an application's host only redirects there and sets its own session cookie.

### Upgrade notes
- **`/access/.auth/callback?login_session=...` now answers 400.** If `OAUTH_LOGIN_URL` names that address, sign-in fails until it names the console's `/login` page.
