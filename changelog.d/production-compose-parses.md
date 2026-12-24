### Fixed

- **`docker compose` accepts the production files again.** Four services required others that only a profile starts (`mailpit`, `ziti-controller`, `demo-app`), so the documented command was refused. They are optional now.
- **The production template sets every variable Compose requires.** `ENCRYPTION_KEY` and `OPENIDX_BYPASS_PASSWORD` were missing. `ZITI_ENABLED` is `false` in the template, because the controller starts only with `--profile ziti`. An existing `.env` is not affected.
- **The production guide writes `.env`, the file Compose reads,** instead of `.env.local`, and fills it with the new `scripts/fill-env-secrets.sh`. It also says what these files still lack before the services start in production mode.
