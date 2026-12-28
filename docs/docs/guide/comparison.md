# OpenIDX compared with Keycloak, Teleport and NetBird or OpenZiti

This page compares OpenIDX with a stack you assemble yourself:

- [Keycloak](https://www.keycloak.org/) for identity and single sign-on,
- [Teleport Community Edition](https://goteleport.com/docs/feature-matrix/) for
  privileged access,
- [NetBird](https://github.com/netbirdio/netbird) or
  [OpenZiti](https://github.com/openziti/ziti) for the network.

**As of December 2026.** Facts about the other products come from their own
documentation, repositories and websites, with a link for each. They change.
Check the link before you decide. Where we could not confirm something, this
page says nothing about it. A missing entry does not mean the product lacks the
feature.

The OpenIDX project wrote this page. We did not run a side-by-side test of the
four products.

## In short

OpenIDX puts identity, access reviews, privileged access and a network overlay
in one product with one console and one command that cuts a person's access.
The stack gives you established parts from separate projects, and you join them
yourself.

OpenIDX is young, has one maintainer, has had no independent security test and
has no feature it calls generally available. If that is not acceptable, use the
stack or a commercial product.

The overlay inside OpenIDX is OpenZiti. Choosing OpenIDX does not avoid running
OpenZiti if you want the overlay.

## Where OpenIDX is weaker

- **Age.** The first release, 1.0.0, is dated 22 May 2026
  ([changelog archive](https://github.com/mhmtgngr/openidx/blob/main/docs/archive/CHANGELOG-1.x.md)).
  The first long-term support line, v2.0, was not released when this page was
  written.
- **Community.** It is small. Do not expect to find other users' answers.
- **One maintainer.** The
  [code owners file](https://github.com/mhmtgngr/openidx/blob/main/.github/CODEOWNERS)
  names one person for everything. The
  [penetration test scope](https://github.com/mhmtgngr/openidx/blob/main/docs/security/pentest-scope.md)
  states that nearly all of the code was written with AI coding agents and
  merged by one person.
- **No independent security test.** There has been no penetration test and no
  third-party review
  ([pentest scope](https://github.com/mhmtgngr/openidx/blob/main/docs/security/pentest-scope.md)).
- **No certification.** The OpenID Foundation conformance suite runs nightly in
  CI, and no certification is claimed. Compliance reports in the product are
  evidence for an audit, not a certificate
  ([maturity matrix](https://github.com/mhmtgngr/openidx#feature-maturity)).
- **No generally available feature.** Every feature is Beta or Experimental
  ([maturity levels](https://github.com/mhmtgngr/openidx/blob/main/docs/MATURITY.md)).
  A full brokered session to a target has not been run in CI or recorded. The
  operator checks on a live install have
  [no dated results](https://github.com/mhmtgngr/openidx/blob/main/docs/evidence/operational.md).
- **Few integrations.** Credential rotation has eight connectors. HR-driven
  joiner and leaver handling supports BambooHR only. Social sign-in, external
  identity providers and Entra ID directory sync are Experimental. A connector
  catalogue is on the
  [roadmap](https://github.com/mhmtgngr/openidx/blob/main/ROADMAP.md) and does
  not exist yet.
- **No paid support.** There is no support contract, no service level and no
  on-call ([support policy](https://github.com/mhmtgngr/openidx/blob/main/SUPPORT.md)).
- **High availability is not proven.** No redundant Helm install has been
  driven end to end. A reference architecture is on the roadmap.
- **Clients.** The mobile app cannot be published to the stores yet. There is no
  iOS or macOS agent package to download.
- **Privileged access protocols.** Session entries are RDP, SSH, VNC, Telnet
  and websites. We found no session proxy for the Kubernetes API or for
  database protocols.
- **Audit retention.** Audit retention rules can be saved in the console, and
  we found nothing that applies them. See
  [Who OpenIDX is for](who-it-is-for.md#retention).

## When to choose the others

Choose the separate products when one of these is true.

- **You need a certified identity provider.** Keycloak publishes
  [OpenID Connect certifications](https://www.keycloak.org/2022/05/oidc-certifications)
  and a [FAPI certification](https://www.keycloak.org/2022/01/fapi).
- **You need a vendor contract.** Red Hat supports its
  [build of Keycloak](https://access.redhat.com/products/red-hat-build-keycloak/).
  Teleport sells Enterprise with
  [round-the-clock support for severity 1](https://goteleport.com/docs/feature-matrix/).
  NetBird sells plans with [support](https://netbird.io/pricing). NetFoundry,
  which sponsors OpenZiti, offers a
  [hosted service with support](https://github.com/openziti/ziti).
- **Your auditors want a vendor with published assessments.** Teleport's
  [trust center](https://trust.goteleport.com/) lists SOC 2 Type II, ISO
  27001:2022 and penetration test reports, most on request.
- **You need Kubernetes or database access with recording.** Teleport covers
  servers, Kubernetes clusters, databases, Windows desktops and web
  applications
  ([README](https://github.com/gravitational/teleport#readme)).
- **You only need one of the three.** If you need single sign-on only, run
  Keycloak. If you need a mesh VPN only, run NetBird or OpenZiti.
- **You need a wide set of client platforms for the network.** NetBird lists
  Linux, Windows, macOS, Android, iOS, FreeBSD and several router and NAS
  systems ([README](https://github.com/netbirdio/netbird#readme)). OpenZiti
  lists [tunnelers and SDKs](https://github.com/openziti/ziti).
- **You want to embed zero trust into your own software.** OpenZiti has
  [SDKs](https://github.com/openziti/ziti) for that.
- **You need a large community and a long history.** Keycloak is a
  [CNCF incubating project](https://www.cncf.io/projects/keycloak/) since April
  2023.

Read the licence limit on Teleport Community Edition first. The
[feature matrix](https://goteleport.com/docs/feature-matrix/) says the Teleport
binaries are free for companies with fewer than 100 employees and less than 10
million US dollars of annual revenue. The source code is AGPL-3.0, and you can
build it yourself under that licence
([Teleport's announcement discussion](https://github.com/gravitational/teleport/discussions/39158)).

## When OpenIDX is worth trying

- You want one place to grant and remove access, and one command that cuts
  sign-ins, privileged sessions and network access together.
- You must keep identity data on your own servers.
- You want access requests, review campaigns and segregation of duties checks
  next to sign-in and privileged access.
- You want a console in Turkish or English.
- You can accept Beta software and test it yourself before you rely on it.

## Features

OpenIDX levels are from its
[maturity matrix](https://github.com/mhmtgngr/openidx#feature-maturity).

| Topic | OpenIDX | The stack |
|---|---|---|
| OpenID Connect and SAML provider | Yes, Beta, not certified | Keycloak: [OpenID Connect, OAuth 2.0 and SAML](https://www.keycloak.org/), [certified for OpenID Connect](https://www.keycloak.org/2022/05/oidc-certifications) |
| LDAP and Active Directory | Sync, Beta, tested against a fake directory | Keycloak [connects to existing directories](https://www.keycloak.org/) |
| Sign-in through other identity providers | Experimental | Keycloak [identity brokering and social login](https://www.keycloak.org/) |
| Single sign-on into the privileged access tool | Built in, same accounts | Teleport Community Edition: [GitHub only](https://goteleport.com/docs/feature-matrix/). SAML and OIDC are [Enterprise](https://goteleport.com/docs/faq/) |
| Access requests | Requests, approvals and review campaigns, Beta | Teleport Community Edition: [limited, roles requested from the command line](https://goteleport.com/docs/feature-matrix/) |
| Session recording | Brokered sessions, Beta | Teleport: [SSH, Kubernetes, database, RDP and web](https://github.com/gravitational/teleport#readme) |
| Locking a user or session | Kill switch, Beta | Teleport locks are [not in Community Edition](https://goteleport.com/docs/feature-matrix/) |
| Network | OpenZiti overlay, optional, and an identity-aware web proxy | NetBird: [WireGuard peer to peer, access rules, posture checks](https://github.com/netbirdio/netbird#readme). OpenZiti: [overlay with policies per identity](https://github.com/openziti/ziti) |

Keycloak can act as the identity provider for
[NetBird](https://docs.netbird.io/selfhosted/identity-providers/keycloak).
OpenZiti accepts tokens from an
[external identity provider](https://netfoundry.io/docs/openziti/learn/identity-providers/).
With Teleport Community Edition you keep a separate set of users, or use GitHub.

In the stack, removing a person means an action in each product, or automation
that you write and test. In OpenIDX the
[kill switch](who-it-is-for.md#one-kill-switch) does it in one call. Each step
is best effort and reports what it could not do. No drill on a live install has
been recorded.

## What you have to operate

Neither choice is one process.

| | Parts you run | Data stores |
|---|---|---|
| OpenIDX, lite install | Seven services and the console | PostgreSQL and three Redis instances |
| OpenIDX, optional | OpenZiti controller and router, Guacamole, Elasticsearch, observability | The OpenZiti controller has its own store |
| Keycloak | Keycloak server | A [production database](https://www.keycloak.org/server/db) such as PostgreSQL, MariaDB, MySQL, Oracle or SQL Server |
| Teleport | Auth Service, Proxy Service and [agents](https://goteleport.com/docs/upgrading/overview/) | [SQLite, etcd, PostgreSQL and others](https://goteleport.com/docs/reference/deployment/backends/) |
| NetBird | [Management, signal and relay, a dashboard and Traefik](https://docs.netbird.io/selfhosted/selfhosted-quickstart) | [SQLite by default, or PostgreSQL](https://docs.netbird.io/selfhosted/postgres-store) |
| OpenZiti | [Controllers and edge routers](https://github.com/openziti/ziti) | A database in the controller, replicated with [Raft](https://netfoundry.io/docs/openziti/reference/ha/overview) in a cluster |

The OpenIDX lite install is for evaluation. It has no TLS and runs in
development mode. The full Compose stack starts about 39 containers and is
Experimental
([README](https://github.com/mhmtgngr/openidx#quick-start)).

NetBird lists
[high availability in its commercial plan](https://netbird.io/pricing). It also
lists identity provider provisioning (SCIM) and SIEM event streaming in paid
plans.

### Upgrades

| Product | What an upgrade asks of you |
|---|---|
| OpenIDX | Back up, read the release notes, upgrade. Migrations go forward only. Direct upgrades are tested from v1.34.0. A minor release each month is the [policy from v2.0](../deployment/release-policy.md). See [Upgrading](../deployment/upgrading.md) |
| Keycloak | [Four minor releases a year, a major every two to three years](https://www.keycloak.org/2024/10/release-updates). Read the [upgrading guide](https://www.keycloak.org/docs/latest/upgrading/index.html) |
| Teleport | [Auth Service first, then Proxy, then agents. One major version at a time](https://goteleport.com/docs/upgrading/overview/) |
| NetBird | [Back up, pull new images, keep management and proxy versions matched](https://docs.netbird.io/selfhosted/maintenance/upgrade) |
| OpenZiti | [Snapshot the database, upgrade controllers one at a time, keep routers close in version](https://netfoundry.io/docs/openziti/reference/ha/upgrading) |

With the stack you follow three release schedules and check after each upgrade
that the parts still work together. With OpenIDX you follow one release
schedule, and you depend on one maintainer to move the bundled components.

### The work

We give no money figures. The work differs like this.

- **The stack:** install three products, connect sign-in between them where the
  edition allows it, write the joiner and leaver automation, collect three sets
  of logs, and follow three sets of security advisories.
- **OpenIDX:** install one product, and do more of your own testing and code
  reading, because fewer people have run it.

## Licences

| Product | Licence |
|---|---|
| OpenIDX | [Apache 2.0](https://github.com/mhmtgngr/openidx/blob/main/LICENSE). The project states that a commercial boundary may apply to some future features and that the current core stays Apache 2.0 |
| Keycloak | [Apache 2.0](https://github.com/keycloak/keycloak) |
| Teleport | [AGPL-3.0 source, Apache 2.0 for the API module](https://github.com/gravitational/teleport#readme). Community Edition binaries have a [company size limit](https://goteleport.com/docs/feature-matrix/) |
| NetBird | [BSD-3-Clause, except management, signal and relay, which are AGPL-3.0](https://github.com/netbirdio/netbird#readme) |
| OpenZiti | [Apache 2.0](https://github.com/openziti/ziti) |

OpenIDX also runs third-party software such as PostgreSQL, Redis, OpenZiti,
Guacamole and, optionally, Elasticsearch. Each has its own licence.

## Maturity and support

| Product | Maturity signals | Free support | Paid support |
|---|---|---|---|
| OpenIDX | No GA feature, no independent test, one maintainer | GitHub issues and discussions, best effort | None |
| Keycloak | [CNCF incubating](https://www.cncf.io/projects/keycloak/), [OpenID certified](https://www.keycloak.org/2022/05/oidc-certifications) | [Mailing list, Slack, issues](https://github.com/keycloak/keycloak#readme) | [Red Hat](https://access.redhat.com/products/red-hat-build-keycloak/) |
| Teleport | [SOC 2 Type II, ISO 27001](https://trust.goteleport.com/) | [Community Slack](https://goteleport.com/docs/feature-matrix/) | [Teleport Enterprise](https://goteleport.com/docs/feature-matrix/) |
| NetBird | [Its site lists ISO 27001 and SOC 2](https://netbird.io/pricing), without saying what applies to self-hosting | [Community](https://netbird.io/pricing) | [NetBird plans](https://netbird.io/pricing) |
| OpenZiti | [Controller high availability is generally available since 2.0.0](https://netfoundry.io/docs/openziti/reference/ha/overview) | [Project repository](https://github.com/openziti/ziti) | [NetFoundry](https://github.com/openziti/ziti) |

If this page is wrong about any product, open an
[issue](https://github.com/mhmtgngr/openidx/issues) with a link to the source.
