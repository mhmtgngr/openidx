### Fixed
- **Access settings the documents name can now be set in each install.** `CSRF_TRUSTED_DOMAIN` was not passed to the access service by any compose file and had no Helm value; `BROWZER_ENABLED` had no Helm value and was fixed to `false` in the lite file; the reference compose file did not pass `ACCESS_APPS_DOMAIN`. The lite, reference and production compose files now pass them, with the same defaults, and the Helm chart has `config.csrfTrustedDomain` and `config.browzerEnabled`.

### Upgrade notes
- A value for one of these already in your `.env` takes effect on the next `docker compose up` where the file did not pass it before: `CSRF_TRUSTED_DOMAIN` (all three), `BROWZER_ENABLED` (lite) and `ACCESS_APPS_DOMAIN` (reference).
