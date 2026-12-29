# Pilot checklist

> **Draft for the maintainer.** For use with a
> [design partner](offer.md)
> ([#971](https://github.com/mhmtgngr/openidx/issues/971)).

## 1. Scope and success criteria

Write these down and have both sides agree before anything is installed.

- [ ] The people in the pilot: how many, employees or vendors.
- [ ] The systems in the pilot: applications for single sign-on, servers for
      privileged access.
- [ ] The start date, the end date and the date of the decision.
- [ ] Who decides, and who operates the install.
- [ ] Each criterion has a number or a yes/no answer, and a way to measure it.

Example criteria. Change them to fit.

| Criterion | How to check | Limit to know first |
|---|---|---|
| Vendors reach two internal systems without a VPN | A vendor user opens a session to each | A vendor's session needs the overlay, a per-user broker identity and recording ([external users](../docs/guide/privileged-access.md#external-vendor-users)) |
| Every privileged session in scope is recorded and can be played back | Play back a sample each week | Only brokered sessions are recorded; the browser terminal and SSH certificates record nothing. Test playback early |
| A user outside the group is refused | The refused check in the [guides](../docs/guide/first-sso.md#check-that-it-works) | |
| A removed person loses access within an agreed time | Run the kill switch with a session open, and time it | Each step is best effort; read the warnings in the response ([one kill switch](../docs/guide/who-it-is-for.md#one-kill-switch)) |
| Users need a second factor | Sign in without one enrolled | |

Check the fit before you agree. For example, SAML sign-on is off until you turn
it on, and has its own limits ([SAML variant](../docs/guide/first-sso.md#saml-variant)).

## 2. Size the environment

The project has no measured figure for how many users one install serves. Start
from these documented floors and measure during the pilot.

| Install | Use it for | Documented size |
|---|---|---|
| [Lite install](../GETTING-STARTED.md#lite-install) | Trying the guides only. No TLS, development mode | 4 GB RAM, 2 CPUs |
| Docker Compose | See the [installation guide](../docs/guide/installation.md#system-requirements) and the [production setup](../docs/deployment/docker.md) | 8 GB RAM minimum, 10 GB or more recommended; 2 CPUs minimum, 4 or more recommended; 20 GB disk minimum |
| Kubernetes, Helm [quick start](../docs/deployment/kubernetes.md#quick-start) | Bundled PostgreSQL, Redis and Elasticsearch | About 6 GiB of memory |

- [ ] Do not run a pilot with real users on the lite install.
- [ ] Plan disk for session recordings and set their retention
      ([retention](../docs/guide/who-it-is-for.md#retention)).
- [ ] High availability is not proven. Agree what happens when OpenIDX is down.

## 3. Data protection (KVKK): questions for counsel

These are questions to take to your lawyers. They are not legal advice, and the
project does not answer them. The
[KVKK and BDDK notes](../docs/guide/who-it-is-for.md#kvkk-and-bddk) quote a few
sources.

- Which personal data will the pilot put into OpenIDX (accounts, sign-in
  records, IP addresses, session recordings with keystrokes), and on what legal
  basis?
- What must employees and vendors be told before their sessions are recorded?
- Does any enabled function send data abroad? See
  [what leaves the install](../docs/guide/who-it-is-for.md#data-stays-in-your-install).
- How long must logs and recordings be kept, and when must they be deleted?
- Does the maintainer's help involve access to personal data? If it does, what
  agreement is needed?
- If you are a bank or are supervised like one, what does the BDDK regulation
  require of this system?

## 4. Before going live

- [ ] Production mode, TLS, and the default administrator password replaced.
- [ ] A database backup taken **and restored** once
      ([backup and recovery](../disaster-recovery.md)).
- [ ] A copy of `.env` or the values file kept safely. Its keys open the
      backups and the recordings.
- [ ] A break-glass way into every system in scope that does not go through
      OpenIDX, stored and tested.

## 5. Rollback plan

Write it before the first user. Name who may call it.

- [ ] Keep the existing VPN and sign-in in place for the whole pilot.
- [ ] For each application, record the sign-in settings it had before, so that
      they can be put back.
- [ ] For each server, record the firewall rules it had before. The pilot
      limits SSH or RDP to the OpenIDX host; removing OpenIDX without restoring
      them locks people out.
- [ ] Change any credential that was stored in the OpenIDX vault for the pilot.
- [ ] Export the audit events and recordings you must keep, before you delete
      anything.
- [ ] Try the rollback once on one application and one server.
- [ ] For a bad upgrade, follow [going back](../docs/deployment/upgrading.md#going-back).
