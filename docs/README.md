# OpenIDX Documentation Map

This directory mixes two very different kinds of writing, and telling them
apart matters:

- **Product documentation** — written for people running or evaluating
  OpenIDX. Kept current; if one of these contradicts the code or the
  [maturity matrix](../README.md#feature-maturity), that is a bug.
- **Engineering artifacts** — design documents, implementation plans,
  audits and reviews written *for contributors at a point in time*. They
  describe the thinking, not necessarily the current behavior. Nothing in
  them overrides a product doc.

The **published documentation site** (mkdocs, built from
[`docs/docs/`](./docs/) via [`mkdocs.yml`](./mkdocs.yml)) is the curated
front door; this directory is the full depth behind it.

---

## Start here (product docs)

| Doc | What it answers |
|---|---|
| [../README.md](../README.md) | **The** quick start (Docker Compose, generated secrets) — maintained in exactly one place |
| [GETTING-STARTED.md](./GETTING-STARTED.md) | Developer setup from source + first-time tasks incl. the authoritative **First Login** |
| [USER_GUIDE.md](./USER_GUIDE.md) | End-user walkthrough of the portal and console |
| [docs/deployment/operator-guide.md](./docs/deployment/operator-guide.md) | **The condensed operator manual**: install paths, the secrets and the production gate, what is enforced and how to check it, upgrade and rollback, the scale knobs in order, backup and drills, alerts, the recurring controls, and what is not done |
| [DEPLOYMENT.md](./DEPLOYMENT.md) | Production deployment reference |
| [MATURITY.md](./MATURITY.md) | What GA, Beta and Experimental mean; the per-feature matrix is in the [README](../README.md#feature-maturity) |
| [../ROADMAP.md](../ROADMAP.md) | The one source of priorities: milestones, and what is on hold |
| [RELEASING.md](./RELEASING.md) | How releases are cut |
| [disaster-recovery.md](./disaster-recovery.md) | Backup/restore and DR drills |

## Security & compliance (product docs)

| Doc | What it answers |
|---|---|
| [SECURITY-HARDENING.md](./SECURITY-HARDENING.md) | The enforced production config gates (`ValidateProduction()`) and hardening checklist |
| [SECURITY-TENANCY.md](./SECURITY-TENANCY.md) | The tenant boundary: FORCE row-level security in depth |
| [THREAT-MODEL.md](./THREAT-MODEL.md) | Trust boundaries, per-component STRIDE, residual risks R1–R8 |
| [COMPLIANCE-CONTROL-MAPPING.md](./COMPLIANCE-CONTROL-MAPPING.md) | SOC 2 / ISO 27001:2022 → capability → evidence |
| [OPENBAO_KEK.md](./OPENBAO_KEK.md) | Vault KEKs from OpenBao instead of env |
| [security/pentest-scope.md](./security/pentest-scope.md) | Scope for the independent penetration test, and the steps to apply for the OpenSSF Best Practices badge |
| [security/cryptography.md](./security/cryptography.md) | Every algorithm, key and certificate, and how each is replaced |
| [security/authentication-and-limits.md](./security/authentication-and-limits.md) | Ways to sign in, their strength, session lifetimes and rate limits |
| [security/authorization-rules.md](./security/authorization-rules.md) | Who may do what, by service, record and field |
| [security/data-classification.md](./security/data-classification.md) | What data is kept, its sensitivity and its protection |
| [security/input-rules.md](./security/input-rules.md) | What each input must look like, and how to reset a second factor safely |
| [security/logging-inventory.md](./security/logging-inventory.md) | What each component logs, where, and for how long |

## Concepts & architecture (product docs)

[IAM_PAM_ZITI_INTERRELATION.md](./IAM_PAM_ZITI_INTERRELATION.md) (the best
conceptual doc — how the pillars share one spine),
[how-network-access-works.md](./how-network-access-works.md),
[zero-trust-architecture.md](./zero-trust-architecture.md),
[OPENIDX_ZITI_ARCHITECTURE.md](./OPENIDX_ZITI_ARCHITECTURE.md),
[OPENIDX_CLIENTLESS_EDGE_ARCHITECTURE.md](./OPENIDX_CLIENTLESS_EDGE_ARCHITECTURE.md).

## Feature & integration guides (product docs)

Identity/OAuth: [OAUTH-OIDC.md](./OAUTH-OIDC.md),
[TOKEN_EXCHANGE_AND_DCR.md](./TOKEN_EXCHANGE_AND_DCR.md),
[MFA_IMPLEMENTATION_GUIDE.md](./MFA_IMPLEMENTATION_GUIDE.md),
[windows/mfa-without-a-phone.md](./windows/mfa-without-a-phone.md).
Provisioning: [SCIM.md](./SCIM.md), [OUTBOUND_SCIM.md](./OUTBOUND_SCIM.md),
[HR_DRIVEN_JML.md](./HR_DRIVEN_JML.md), [SSF_CAEP.md](./SSF_CAEP.md).
ZTNA: [PUBLISHING_A_SERVICE.md](./PUBLISHING_A_SERVICE.md),
[app-publishing.md](./app-publishing.md),
[ZITI_EASY_DEPLOYMENT.md](./ZITI_EASY_DEPLOYMENT.md),
[ZITI_HA_DEPLOYMENT.md](./ZITI_HA_DEPLOYMENT.md),
[ziti-nat-firewall-requirements.md](./ziti-nat-firewall-requirements.md),
[host-firewall-baseline.md](./host-firewall-baseline.md),
[enterprise-lb-firewall-integration.md](./enterprise-lb-firewall-integration.md),
[browzer-public-vhost-generator.md](./browzer-public-vhost-generator.md).
Posture/EDR: [EDR_MDM_POSTURE.md](./EDR_MDM_POSTURE.md),
[WAZUH_EDR_INTEGRATION.md](./WAZUH_EDR_INTEGRATION.md).
Notifications: [NTFY_PUSH_NOTIFICATIONS.md](./NTFY_PUSH_NOTIFICATIONS.md),
[mobile/push-mfa-delivery.md](./mobile/push-mfa-delivery.md) (how push-MFA
prompts reach the phone, and why there is no Firebase SDK in the client).
Clients — registration, MFA, ZTNA tiers and permissions across the Windows
agent, the Android agent and the companion app, with the findings that shaped
it: [CLIENT-ACCESS-DESIGN.md](./CLIENT-ACCESS-DESIGN.md).
Mobile: the client is the Flutter app in [`client/`](../client), over the same
Go engine as the desktop agent. The API contracts below are still current; their
file references point at the deleted Expo prototype and are being retargeted:
[mobile-authenticator-developer-guide.md](./mobile-authenticator-developer-guide.md),
[mobile-openziti-integration-guide.md](./mobile-openziti-integration-guide.md),
[mobile-mfa-and-ziti-posture-access.md](./mobile-mfa-and-ziti-posture-access.md).
API: [../api/openapi/](../api/openapi/) — per-service OpenAPI specs,
including the full `/pam/*` surface in `access-service.yaml`
([api/](./api/) here is the Swagger-UI viewer for them).

## Runbooks (product docs)

[GOING_DARK_RUNBOOK.md](./GOING_DARK_RUNBOOK.md),
[multitenancy-upgrade-runbook.md](./multitenancy-upgrade-runbook.md),
[remote-support-runbook.md](./remote-support-runbook.md),
[tier3b-cutover-runbook.md](./tier3b-cutover-runbook.md),
[openidx-k8s-always-on.md](./openidx-k8s-always-on.md),
[ci-over-ziti-overlay.md](./ci-over-ziti-overlay.md),
[remote-access-lifecycle-scenarios.md](./remote-access-lifecycle-scenarios.md).

---

## Engineering artifacts (contributor-facing; point-in-time)

Design docs, plans, audits and reviews. Read them for the *why*; verify
any *what* against the code before relying on it.

- **Plans & designs**: [plans/](./plans/) (the convergence rollout plan
  and the third-party access and temporary privilege framework live here), [access-model-redesign.md](./access-model-redesign.md),
  [access-and-login-convergence-design.md](./access-and-login-convergence-design.md),
  [architecture/](./architecture/) (per-topic design notes and reviews),
  [v2-multitenancy-design.md](./v2-multitenancy-design.md) (the June 2026
  multi-tenancy design; what shipped is in
  [SECURITY-TENANCY.md](./SECURITY-TENANCY.md)),
  [IMPLEMENTATION_PLAN_PARALLEL.md](./IMPLEMENTATION_PLAN_PARALLEL.md),
  [selfheal/](./selfheal/) (self-heal loop design + runbook),
  [ux-audit/](./ux-audit/) (admin-console UX audit and UI roadmap).
- **Audits & reviews**:
  [API_CONTRACT_INTEGRITY_AUDIT.md](./API_CONTRACT_INTEGRITY_AUDIT.md),
  [production-audit-2026-07-16.md](./production-audit-2026-07-16.md),
  [architecture-and-ha-review.md](./architecture-and-ha-review.md).
- **Contributor references**:
  [good-first-issues.md](./good-first-issues.md) (starter tasks with code
  pointers),
  [FRONTEND_NAVIGATION.md](./FRONTEND_NAVIGATION.md),
  [SCIM-FEATURES-LOCATION.md](./SCIM-FEATURES-LOCATION.md).

## Drafts for the maintainer

Not approved, sent or published.

- Design partner programme: [offer](./design-partner/offer.md),
  [pilot checklist](./design-partner/pilot-checklist.md),
  [scorecard](./design-partner/scorecard.md).
- Launch, after milestone M1: [launch plan](./launch/launch-plan.md) and its
  post drafts.

## Historical (superseded — kept for context, bannered)

[FEATURE_PRIORITY_PLAN.md](./FEATURE_PRIORITY_PLAN.md),
[DEV-BRANCH-SUMMARY.md](./DEV-BRANCH-SUMMARY.md) (a January 2026 branch
snapshot),
[IMPLEMENTATION_PLAN_PARALLEL.md](./IMPLEMENTATION_PLAN_PARALLEL.md) (the
July 2026 parallelisation board) — all carry banners pointing at the
current docs.

## Archive (dated records, not maintained)

[archive/](./archive/) holds session-log documents. Each starts with a
one-line note giving its date. Nothing is added to them.

- [PROJECT-READINESS-GUIDE.md](./archive/PROJECT-READINESS-GUIDE.md): the
  readiness programme, 2026-09-01 to 2026-09-24. The state of each feature
  is now the [maturity matrix](../README.md#feature-maturity), and the
  recurring controls are in [evidence/](./evidence/).
- [2026-09-13-global-scale-cell-architecture-plan.md](./archive/2026-09-13-global-scale-cell-architecture-plan.md)
  and [2026-09-13-global-scale-roadmap.md](./archive/2026-09-13-global-scale-roadmap.md)
  (in Turkish): the global-scale programme, frozen by
  [ADR 0001](./adr/0001-product-focus-and-trusted-core.md). Its design stays
  in [architecture/](./architecture/).
- [PASSWORDLESS_AND_PUSH_MFA_IMPLEMENTATION.md](./archive/PASSWORDLESS_AND_PUSH_MFA_IMPLEMENTATION.md):
  the January 2026 implementation report. The current guide is
  [MFA_IMPLEMENTATION_GUIDE.md](./MFA_IMPLEMENTATION_GUIDE.md).

## Türkçe / Turkish-language docs

- [FEATURE_TEST_GUIDE_TR.md](./FEATURE_TEST_GUIDE_TR.md) — uçtan uca
  özellik test rehberi (end-to-end feature test guide, Turkish).
- [openidx-trafik-mimarisi.md](./openidx-trafik-mimarisi.md) — trafik
  yönetimi mimarisi (traffic management architecture, Turkish).
