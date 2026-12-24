# Ten applications through the built-in proxy, 2026-12-24

What this records: whether ordinary web applications work when they are
published through the identity-aware proxy, with nothing set per application.
It is the compatibility criterion of Aşama 0 in
[the web access design](../plans/2026-12-22-tarayici-erisim-katmani-design.md)
(at least eight of ten).

**The ten were chosen by Claude, not by the maintainer.** The criterion asks for
the maintainer's own list, so it is met only once the maintainer accepts this
one or runs another.

## Setup

- The production Compose install (`scripts/prod-up.sh`), services built from
  this branch, on one 4-core machine. The certificate was self-signed and
  Elasticsearch ran without its memory lock.
- `ACCESS_REQUEST_BARRIER=enforce`; assignment enforced, as the install ships.
- Each application: registered with its internal address, published with one
  call, one person assigned. No other setting.
- Chromium, driven by a script: sign in to OpenIDX, open the application, sign
  in to it, then submit a form or save something.

## Result: ten of ten

| Application | Image digest (start) | What was done | Result |
|---|---|---|---|
| Grafana | `5dad0df181cb` | sign-in, create a team | works |
| Gitea | `619803f3608f` | sign-in, create a repository | works |
| Portainer CE | `5f54937b7cd8` | create the first administrator | works |
| Uptime Kuma 1 | `70233f4acb51` | set-up and save a monitor, all over WebSocket | works |
| Vaultwarden | `56a42f2a8c00` | create an account | works |
| Adminer | `4a422b3bb2b5` | sign-in, create a database | works, after the fix below |
| RabbitMQ management | `6d46b6db6905` | sign-in, create a queue | works |
| WordPress | `02ef7e6591dd` | install, sign-in, save settings | works |
| Jenkins LTS | `0b1ae98a2220` | create a job (its own sign-in was switched off) | works |
| pgAdmin 4 | `be5b963a2c81` | sign-in, open the object browser | works |

- A person who is assigned to none of them got 403 from all ten.
- The kill switch closed an open WebSocket 44 ms after the call, and the next
  request landed on the sign-in page. One measurement.
- First start of the install, images already built: 136 seconds. One
  measurement.

## What the trial found

- **Sign-ins shared one allowance.** The last step of every sign-in to a
  published application is a call from access-service to oauth-service. The rate
  limiter counted them all as one address, so an install refused sign-ins after
  20 in a minute, for everybody. Fixed; afterwards 40 sign-ins in 6 seconds all
  succeeded.
- **The first publish after a start could be refused** for up to half a minute,
  while the platform's own names were looked up. They are now looked up at
  start. Covered by a test; not measured again on the install.

## Not tested

- An application with Windows integrated authentication, which the criterion
  names. None was available here.
- An application with its own service worker. Vaultwarden was chosen for it, but
  the current version registered none.
- SAML POST to an application, an application behind a private certificate
  authority, `git` over HTTPS and webhooks: the design expects these not to work
  yet.
- Long use, large uploads, and any browser other than Chromium.
