# Governance (IGA)

Identity governance answers two questions an auditor will ask, and one your
users will: **who has access to what**, **who said they should**, and **how do
I ask for more**. OpenIDX answers all three from the same database as the IdP,
the PAM broker and the network overlay — which is why a revoke here severs a
live session there.

## The loop

```mermaid
flowchart LR
    R[Request] --> A[Approve]
    A --> F[Fulfil]
    F --> E[Entitlement]
    E --> C[Certify]
    C -->|revoke| X[Sever]
    C -->|keep| E
    E -.->|time-boxed| X
    X --> S[Audit trail]
```

Everything below is a step in that loop. The important property is that
**fulfilment is real**: approving a request grants the access, and if the grant
fails, the approval reports the failure instead of closing the ticket
(`internal/governance/workflows.go`, `fulfillRequest`).

## Requesting access

A user asks for access from **My Access → Request Access** in the console, or
over the API:

```bash
curl -X POST https://openidx.example.com/api/v1/governance/requests \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"resource_type":"application","resource_id":"<app-id>","justification":"On-call rotation"}'
```

Requests can be time-boxed. A **JIT** grant carries an expiry, and a background
worker revokes it when the clock runs out rather than leaving it to a human to
remember (`StartJITExpirationChecker`). That is the difference between
"temporary access" as a policy and as a fact.

Users track their own requests at `GET /requests`, and cancel one with
`POST /requests/{id}/cancel`.

A **PAM connection** is requested the same way (`resource_type` `pam_entry`).
The requester picks one of the PAM entries they already see but cannot connect
to: seeing an entry (a standing grant of any action on it) is what makes them
eligible to ask, and connecting is what they ask for. The request needs a
duration. Approving it writes a `connect` grant on the entry that ends with
the request's window, and the expiry sweep ends that grant, not any other
grant the user holds on the entry. An entry that asks for a launch approval
still asks for it at connect: the request says the user may reach the entry in
this window, and the launch approval says someone knows they are connecting
now.

## Approving

Approvers see their queue at **Governance → Access Requests**, or
`GET /api/v1/governance/my-approvals`. A decision is
`POST /requests/{id}/approve` or `/deny`.

Who approves what is an **approval policy** (`/approval-policies`): match on
the resource, name the approvers, and require one step or several. A
multi-step policy advances only when each step is satisfied, so
"manager, then application owner" means both, in that order: an approver of a
later step does not see the request until it reaches them. A step's
`min_approvals` is how many of its approvers must say yes (one when unset);
the rest are skipped once it is met. A request nobody answers within the
policy's `max_wait_hours` expires, with an audit event. A policy whose step
cannot reach its `min_approvals` refuses the request with the reason rather
than filing one nobody can approve.

One person approves at most one step of a request. An approver of an earlier
step who is also an approver of a later one is refused there (`four_eyes`),
and the later step needs someone else; they can still deny. A chain of two
steps is two people's decision.

An approver is held at the decision to what put them on the request when it
was filed. Someone named through a role or a group must still hold the role
or the membership, with its window open. Someone named as the requester's
manager must still be their manager, and an external user's sponsor must
still be their sponsor. If not, they can neither approve nor deny
(`approver_no_longer_eligible`), and the request leaves their queue. The other
approvers of the step decide it, or the request expires at the policy's
`max_wait_hours`. A step that names a user is not re-checked, and neither is a
request filed before this check existed.

### Who is told

- **The approvers of the step a request waits at** are told when it reaches
  them: when it is filed, and when the step before it is satisfied. The
  notification type is **Approvals waiting for you** (`approval_pending`).
- **The requester** is told:
  - when the request is approved and the access granted;
  - when it is denied;
  - within the hour before a time-bound access ends, once;
  - when that access ends, or the request expires unanswered.

  The notification type is **Your access requests** (`request_update`).
- Each person can switch either type off on their notification preferences.
- **The organization's webhook subscribers**, a SIEM for one, hear the same
  moments whatever anyone's preferences say: `access_request.created`,
  `.approved` (with the window's end), `.denied`, `.expiring` and `.ended`.

## Certification campaigns

A campaign asks owners to confirm, item by item, that access is still
warranted. A **review** is one round of that; a **campaign** is a review that
recurs on a schedule. Both live under **Governance → Access Reviews**.

One round:

```bash
curl -X POST https://openidx.example.com/api/v1/governance/reviews \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Q3 user access",
    "type": "user_access",
    "reviewer_id": "<manager-user-id>",
    "start_date": "2026-10-01T00:00:00Z",
    "end_date": "2026-10-31T00:00:00Z"
  }'
```

Five review types, each populated from real state rather than a spreadsheet
(`populateReviewItems` in `internal/governance/service.go`):

| `type` | What each item is |
|---|---|
| `user_access` | one enabled user's direct assignment to one role, named by the role |
| `role_assignment` | the same assignment, named by what it grants: a composite role's item reads `platform_admin (also grants: auditor, reader)`, so the reviewer certifies the reach, not the label |
| `application_access` | one enabled user's membership in one group (groups are how applications are assigned) |
| `privileged_access` | one enabled user's assignment to `admin`, `manager` or `auditor` |
| `vendor_access` | one grant an external (vendor) identity holds; by default each goes to that identity's sponsor |

Reviewers decide per item at `GET /reviews/{id}/items`, or in bulk with
`POST /reviews/{id}/items/batch-decision`. A review is completed only when
every item is decided (409 otherwise). A **revoke** decision does not file
a ticket — it removes the entitlement, and because entitlements drive the
overlay and the PAM broker, the user's reach shrinks with it.
A revoked item is final: the access is already gone, so grant it again rather
than changing the decision.

Nobody keeps their own access by reviewing it. Approving or flagging the item
about your own access is refused, whether you are the named reviewer, the
item's reviewer or an administrator; you may still revoke it. A batch decides
the other items and returns those in `refused`, with the reason. The
organization's only administrator may keep their own access, and the audit
event marks it as a self-review.

When a review is started, the items about its reviewer's own access go to
another administrator, who is told; with no other administrator they stay with
the reviewer.

To make it recur, create a scheduled campaign (`POST /campaigns`) with a
`schedule`, a `reviewer_strategy`, and `auto_revoke` if undecided items should
expire closed rather than open. That happens `grace_period_days` after the
deadline, and reviewers may still decide until then.

When the deadline passes, the run and its review close together and no further
decision is taken. Without `auto_revoke` the access stays, every item nobody
decided is recorded as not decided, and the administrators are told how many
there are. Run the campaign again to review them. `POST /campaigns/{id}/run` starts a round now;
`GET /campaigns/{id}/runs` is the history you show an auditor.

A campaign with the `specific_user` strategy whose named reviewer has since been
disabled, or can otherwise no longer review, gives the run to an administrator.
The administrator's notification says so, and so does the run
(`reviewer_replaced`).

## Attestation campaigns

An attestation campaign is a one-off certification with its own page,
**Attestation Campaigns** (`/api/v1/attestation-campaigns`). Launching it makes
one item per grant of its type, all of them or none, and each reviewer decides
their own items. An item records who decided it and when. A decision and a
delegation are written to the audit log with who did it, to whose access and the
reason.

Nobody reviews their own access. When the reviewer of an item would be the
person whose access it is, at launch or on delegation, it goes to another
administrator; when there is none it has no reviewer and the launch says how
many such items there are. A decision on your own access is refused, for
administrators too, unless you are the organization's only administrator; the
audit event then marks it as a self-review.

A revocation that
would leave the organization with no administrator is refused and the item stays
undecided.

A revocation, by a reviewer or at the due date, also queues the cutting of the
user's live overlay circuits when the item is a role, group, application or
entitlement. Where a vendor engagement grants a revoked application, the
engagement stops covering it for that person, so it is not granted again.

The governance service acts on the campaign's time once an hour:

- **Due date.** The campaign closes and takes no more decisions. Undecided
  items are recorded as not decided and the access stays; the administrators
  are told. With **auto-revoke** they are revoked instead: the access is
  removed and the user's tokens are cut, as for a reviewer's revocation. The
  organization's last administrator keeps the role, here too. Auto-revoke needs a due
  date, and a campaign cannot be launched after its due date.
- **Reminders** (`reminder_days`, by default 7, 3 and 1): each reviewer who
  still has items is told as each of those days before the due date is reached.
- **Escalation** (`escalation_after_days`, by default 14): the administrators
  are told once of each item still undecided that many days after launch.

A campaign that was already past its due date when due dates began to be acted
on is closed with nothing revoked.

## Entitlements: who has what, computed

`GET /entitlements` is the joined answer across users, groups, roles and
applications — the thing you export when an auditor asks "show me who can
reach the finance app".

- `GET /entitlements/orphans` — access with no owning identity (a leaver's
  leftovers, a deleted group's members).
- `GET /entitlements/statistics` — counts by type, for the dashboard.
- `POST /entitlements/rebuild` — recompute after a bulk import.

## Separation of duties

An SoD rule says two entitlements must not be held by the same person
("raise a payment" and "approve a payment"). OpenIDX enforces SoD **at grant
time** on the role path: fulfilling a request that would create a violation
fails closed with an `SoDViolationError`, and the approval reports the refusal
rather than closing as done (`checkSoDForRoleGrant`). It also sweeps for
violations that predate the rule:

```bash
curl -X POST https://openidx.example.com/api/v1/governance/sod/sweep \
  -H "Authorization: Bearer $TOKEN"
```

Findings land in `GET /sod/violations`, each with a status you move as you
remediate (`POST /sod/violations/{id}/status`). The preventive half failing
closed is deliberate: a rule that only reports is a rule that gets ignored.

## Lifecycle: joiner, mover, leaver

Lifecycle policies (**Governance → Lifecycle Policies**) turn a change in
identity state into a change in access — a new hire gets the baseline, a
transfer loses the old department's roles, a leaver is deprovisioned. Preview
one against the current population before you arm it:

```bash
curl -X POST https://openidx.example.com/api/v1/lifecycle-policies/preview \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"trigger":"user.disabled","conditions":[],"actions":[{"type":"revoke_all_access"}]}'
```

Executions are recorded (`GET /lifecycle/executions`) so "the policy ran" is
something you can show rather than assume.

For the leaver path specifically, the **kill switch** on the user's admin page
is the synchronous version: it severs tokens, sessions, vault checkouts, live
privileged sessions and network circuits, and reports which of those failed
rather than claiming success.

## External (vendor) users

A supplier's or contractor's people get their own accounts, managed on
**Identity → External Users**. Each account belongs to a vendor organization,
has an internal sponsor and has an end date. None of the three is optional.

- **Invite.** On the Invitations tab, give the person's address, the vendor
  and optionally a sponsor, a lifetime and groups. The address must be in one
  of the vendor's allowed domains, and the lifetime stays within a year and
  the vendor's contract. Only groups an administrator opened to external users
  (**Groups → Edit → Open to external (vendor) users**) can be chosen. The
  invitation link opens a page where the person sets a password and then an
  authenticator app. The account cannot sign in until the app's code is
  confirmed.
- **What an account may hold.** An external account holds only the `user`
  role and the groups opened to external users. It never approves a request
  or receives a delegation. Its access requests must name a duration that
  ends no later than the account does. The database refuses anything else, whichever screen
  or API asks.
- **What they may ask for.** On a vendor's **closed list**, its external
  users ask only for the PAM entries, applications and network services
  opened to that vendor (`/vendor-orgs/{id}/targets`), and are shown only
  those PAM entries. Anything else is refused (`external_target_not_open`).
  Off by default: an administrator turns it on per vendor, with the
  **Closed list** switch on **External Users → Vendor organizations**, and
  opens targets under **Targets**. An external user never asks for a vault
  credential (`external_reveal_forbidden`).
- **Who approves their requests.** The sponsor, first. An external user's
  access request starts with a step for their sponsor, before any step the
  approval policy adds, and the sponsor is not an approver of the policy's
  steps even when they hold the approver role: the policy's approvals come
  from someone else. No auto-approve condition skips the sponsor. Without a
  policy, the default administrator approves after the sponsor. When that
  administrator is the sponsor, nobody else is left, and the request is
  refused until a policy covers it. The same holds for a PAM launch approval:
  the sponsor gives it.
- **How access ends.** Suspend or disable an account from its row; either
  signs the person out everywhere at once, and each needs a reason.
  Suspending a vendor suspends all its accounts the same way. The
  identity service also ends accounts on its own every minute:
  - an account past its end is expired;
  - an account whose sponsor left or was disabled is suspended;
  - an account of a closed vendor is disabled;
  - an account of a suspended vendor is suspended;
  - a suspension nobody reverses within 7 days becomes final. The 7 days do
    not run while the vendor is suspended, and start again when it is
    active.
- **Bringing one back.** A suspended account can be reactivated within 7 days
  by naming a new sponsor. An expired or disabled one needs a new invitation.

[Identity API → External users](../api/identity.md#external-users) has the
routes and the refusal codes. An external user's privileged sessions run under
fixed controls, whatever the entry says: approved, recorded, on the overlay,
hardened and at most a working day long, with no credential handed over.
[Privileged access → External (vendor) users](privileged-access.md#external-vendor-users)
lists them.

## Policies that decide, and policies that describe

Two policy engines meet here, and the difference matters:

- **Access policies** (`/policies`) and **ABAC policies** (`/abac-policies`)
  are evaluated at the enforcement points — the token endpoint and the access
  proxy. ABAC has three modes (`ABAC_ENFORCE=off|observe|enforce`); in
  `observe` it records what it *would* deny without denying it, so you can see
  the blast radius before you turn it on. The console shows which mode is
  live. A new install starts in `observe` and stays there: `enforce` is not a
  default, it is a step you take (decided in #956). Take it once the
  `access.abac.would_deny` records name only the people your policies are
  meant to stop; the
  [configuration reference](../deployment/configuration.md#turning-the-gates-on-for-an-existing-install)
  has the steps.
- **Approval policies** describe who signs off. They gate the request, not the
  request's runtime.

Test either without granting anything: `POST /policies/{id}/evaluate` and
`POST /abac-policies/evaluate` run the same evaluator production runs.

## Delegated administration, and what its scope really does

A delegation hands one person a named set of administrative permissions until
a date, within your organization.

**A new delegation can only be scoped to the Organization.** That scope is
enforced, by the tenant predicate the delegation is read under. Group, Role and
Application scopes are refused when you create a delegation or edit one,
because they were never enforced. The permission check compares resource and
action only, so a narrower scope did not stop the delegated permissions
applying wherever that permission is checked in your organization.

**Delegations created before this change keep their scope and still work.**
They grant what they always granted: their permissions across the whole
organization. The console marks each one "not enforced", and you can still edit
its permissions, expiry and status. Check that each of those permission sets is
one you would grant across the whole organization.

Enforcing a narrower scope needs the identity of the resource each request acts
on, which the permission middleware does not have. Narrowing an existing
delegation would also silently revoke access someone relies on. Until
scope-aware enforcement exists, refusing the narrower scopes keeps the console
from offering a control it does not enforce (#956).

## What is API-only today

Three governance-adjacent capabilities ship with a working API and no console
screen. They are documented rather than hidden:

| Capability | Where |
|---|---|
| Outbound SCIM provisioning to downstream apps | `POST /api/v1/provisioning/targets` |
| HR-driven joiner/mover/leaver (BambooHR, generic HRIS) | directory type `bamboohr` via the directories API |
| Shared Signals (SSF/CAEP) stream transmission | `POST /ssf/streams` on the oauth service |

See [Provisioning (SCIM)](../api/provisioning.md) and the OpenAPI specs for
request shapes.

## Going deeper

- [Concepts — the four pillars](concepts.md) for how governance relates to
  IAM, PAM and ZTNA.
- [Governance API](../api/governance.md) for the full endpoint list.
- [Privileged Access](privileged-access.md) — a certification revoke ends a
  live PAM session, and this is why.
