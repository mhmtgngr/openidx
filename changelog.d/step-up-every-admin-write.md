### Security
- **With `STEPUP_GATE=enforce`, every administrative write asks for a recent
  second factor.** The identity, governance and provisioning services now apply
  the rule admin-api, access-service and oauth-service already did: creating or
  changing users, groups, roles and identity providers, governance policies,
  campaigns, reviews and access-request decisions, provisioning rules and
  targets, and SCIM writes made with a person's token. Self-service pages,
  including the one where a second factor is enrolled, reads, API keys, service
  accounts and client-credentials tokens are not affected. Refusals, and in
  `observe` what would have been refused, are in the unified audit log.

### Upgrade notes
- **Administrators need a second factor for user, governance and provisioning
  changes** where `STEPUP_GATE` is `enforce`, the default of the production
  Compose install and of the Helm chart in production. Without one verified
  within `STEPUP_MAX_AGE` (15 minutes), the change answers `403
  step_up_required`: enrol a factor; the console then asks for it. A script that uses an
  administrator's own token for these APIs needs one from such a sign-in; an
  identity provider that calls the SCIM server with its client credential
  carries on as before.
