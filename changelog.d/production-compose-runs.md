### Added

- **`scripts/prod-up.sh` starts the production Compose install.** `./scripts/prod-up.sh --domain openidx.example.com` writes the secrets, replaces the admin's published password, starts everything and waits until it is healthy. `--letsencrypt` gets a certificate, `--reset-admin-password` sets a new password.
- **An internal CA for the production Compose install.** The services and the three Redis instances speak TLS with certificates the install issues itself, and the edge verifies them.

### Changed

- **The production Compose edge sends each API prefix straight to its service.** APISIX and etcd are in the `apisix` profile, Alertmanager in `monitoring`, certbot in `letsencrypt`. An install that relied on them sets `COMPOSE_PROFILES` in `.env`. The site's name comes from `DOMAIN`; it was fixed in the files.
- **Only ports 80 and 443 are public in the production Compose install.** PostgreSQL, Redis, Elasticsearch, OPA and the services are bound to 127.0.0.1 or not published.
- **Every access control is enforced in the production Compose install,** and mail is optional.
- **`PAM_REQUIRE_ZTNA=enforce` no longer needs an overlay broker address when no Guacamole broker is configured.** With a broker it is required as before.

### Fixed

- **The production Compose install starts.** Every service stopped at its production check, the edge failed without a certificate, and the certbot job needed a shell its image does not have.
- **Production database backups.** The job had no `pg_dump`, wrote empty files and reported success. It now runs in the PostgreSQL image, reports a failure, and keeps owners and grants, without which the services cannot use a restored database. **Check the backups you have.**
- **Sign-in has a request allowance of its own.** It shared one counter with every other request from the same address, so opening the console could use up the 20 sign-in attempts a minute.
- **The `migrate` image contains the program.** `Dockerfile.service` copied a directory in its place.
