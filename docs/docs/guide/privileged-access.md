# Privileged Access (PAM)

Privileged access in OpenIDX means two things working together: a
**credential vault** that owns powerful secrets so people don't, and a
**session broker** that opens SSH/RDP/VNC connections *for* you — with the
credential injected server-side, the session recorded, and the whole thing
riding the zero-trust overlay so the target needs no inbound port.

## How a privileged session works

```mermaid
sequenceDiagram
    participant U as User (browser)
    participant C as Console
    participant A as Access Service
    participant V as Vault
    participant T as Target (dark, over Ziti)
    U->>C: Open My Apps & Network → Connect
    C->>A: connect to PAM entry
    A->>A: permission / approval gate
    A->>V: fetch credential (never shown to user)
    A->>T: dial over the OpenZiti overlay
    A-->>U: live terminal / desktop in the browser
    A->>A: record session, write audit events
```

The user never sees the password or key. A session lasts as long as the
access that opened it: when the grant ends (a request's window closes, an
administrator removes it, the role or group carrying it goes) or the admin
kill switch is pressed, the live session ends within half a minute, not just
future ones. A session an administrator opened without a grant is not ended
for the lack of one.

## For admins: setting it up

1. **Create a connection (PAM entry).** Console → **Privileged Connections**.
   Choose the protocol (SSH/RDP/VNC) and the **renderer**:
   *Guacamole* (the default full remote-desktop broker) or *wasm-ssh*
   (in-browser xterm.js SSH over a WebSocket relay — no guacd needed).
2. **Point it at a vaulted credential.** Console → **Vault Secrets**.
   Secrets are envelope-encrypted (AES-256-GCM under a rotatable KEK);
   automated **rotation policies** cover SSH, AWS IAM, GCP service
   accounts, Postgres, MySQL and LDAP credentials.
3. **Grant access.** PAM entry grants name the users or roles that may
   connect or reveal, optionally time-bounded. A user can also ask for a
   time-bound connection through **Access Requests**; approving the request
   writes the grant, and it ends with the request's window. Sensitive entries can
   require **checkout approval** — the request lands with approvers before
   a session can start. **Break-glass** exists for emergencies and is
   loudly audited.
4. **Put it on the overlay.** A PAM target reached over OpenZiti has no
   inbound port anywhere. The OpenZiti broker's guacd reaches it through the
   `ziti-tunnel` beside it. For SSH, the browser terminal and the command gate
   connect from the access service, which dials the entry's service with its
   own overlay identity (`access-proxy`); that identity may dial the SSH
   entries' services and no other PAM service. While the access service's
   overlay is not connected, the browser terminal and an entry with command
   rules are refused. Neither ever connects to the target's own address
   instead.
5. **Pin the SSH host key.** An entry's `settings.ssh_host_key` takes one
   `authorized_keys` line (the same shape the SSH rotator's connector config
   uses). The `known_hosts` line in `settings.host-key` pins a key too, when
   `ssh_host_key` is not set. When either is set, the clientless SSH relay **enforces** it: a
   different host key fails the connection, and a stored key that cannot be
   parsed fails it too — never a quiet fall back to accepting anything.
   A Guacamole session on an entry without command rules is held to the same
   pin: the launch gives it to guacd as `host-key`. guacd chooses which of the
   target's host key types to ask for, and a pin of another type refuses the
   session. guacd 1.3 against OpenSSH's default keys asks for ECDSA
   (`ssh-keyscan -t ecdsa`); pin that one, and try a session with the guacd you
   run. The browser terminal and the command gate ask for the type pinned.
   When it is not set the hop is unpinned, and both the service log and the
   `pam.ws_connect` audit event say so (`host_key_pinned: false`), so
   "which of my entries accept any host key" is a question you can answer.
   Set `PAM_SSH_REQUIRE_HOST_KEY=true` to refuse unpinned entries outright, in
   the browser terminal and in Guacamole sessions.
   A user with an `edit` grant describes an entry and keeps its connection
   details: name, description, username, domain, a new secret, and the settings
   that only change how a session looks and types (`color-depth`,
   `color-scheme`, fonts, size, keyboard layout, locale, time zone). What
   protects the entry is an administrator's, and a save that would change any of
   it gets a 403 (`entry_policy_admin_only`, with the `field`):
   - `allow_reveal`, `require_approval`, `record_session`,
     `require_moderator`, `dual_control_required`, `exclusive_checkout`,
     `break_glass_enabled`, `renderer`;
   - `rdp_cert_mode`, `rdp_cert_fingerprints`, `allow_copy`, `allow_paste`,
     `allow_file_transfer`, in either direction;
   - `folder_id` and `tags`, because command rules are scoped to them;
   - every other entry of `settings`, among them the pinned SSH host key
     (`ssh_host_key`, `host-key`), the RDP gateway (`gateway-*`),
     `password-regex`, `security`, `read-only`, `command` and the RemoteApp
     keys;
   - `hostname` and `port` of an entry on the OpenZiti overlay.

   Sending a value back unchanged passes. A boolean, `folder_id`, `tags` or a
   setting that is left out of the save counts as a change when the entry holds
   one, so a client sends back what it read.
   An `edit` grant also does not move a stored credential to another machine
   or account: changing the hostname, port, URL origin (scheme, host and port),
   username or domain of an entry that keeps one needs a new secret in the same save
   (`target_change_needs_credential`), and only an administrator links an entry
   to a credential entry (`credential_link_admin_only`) or moves an entry whose
   own secret has a rotation policy (`target_change_rotated_credential`).
   A secret kept in an entry's `settings` (a name holding `password`,
   `passphrase`, `private-key`, `secret`, `token` and the like, at any depth)
   is never sent back, to an administrator either: it reads as
   `__openidx_stored_secret__`, and saving that value keeps the stored one.
6. **Recordings & retention.** A recording is encrypted once its session has
   ended, when `RECORDINGS_ENCRYPTION_KEY` is set (the install scripts and the
   Helm chart generate one). It is kept until the period you set, with retention policies and **legal holds**. The session broker records;
   the browser SSH terminal and an SSH certificate record nothing, so an
   entry whose sessions are recorded (`record_session`) refuses both
   (`recorded_entry_needs_broker`), and an entry cannot be both recorded and
   set to open in the browser terminal. The PAM policy counts as the entry's
   own setting: where it records every internal session, both are refused, and
   the console opens such an entry through the broker instead. Recordings and
   transcripts
   are reviewable from the console; the audit trail links session,
   credential, and user.
7. **Quick Links.** Curate a searchable launcher of external tools and
   PAM connections for users (`type=external` opens a vetted URL,
   `type=pam` launches the brokered session clientlessly).
8. **Send the sessions to your SIEM.** Subscribe a webhook to:
   - `pam.session.started`: the session, entry, user and protocol, and
     whether the user is external and the session recorded;
   - `pam.session.ended`: the same, with `reason`, and `actor_id` when
     someone asked for the end. The reasons are:
     - `grant_ended` and `max_duration` (the lifecycle sweep);
     - `account_disabled`, `kill_switch` and `sponsor_ended`;
     - `risk_suspended` (the session risk scorer);
     - `closed` (a browser terminal closed);
     - `ended` (the user or an administrator ended it);
     - `moderation_ended` (the moderation that admitted it ended);
     - `shared_connection` (another session on its connection ended, under the
       same broker account: the user's own, or the shared one);
     - `broker_not_configured` (an administrator ended it, and its broker is
       not configured, so nothing was cut).
   - `pam.break_glass`: the entry, the user and their justification.
   - `pam.session.risky_command`: an ended SSH session's transcript matched
     the policy's risky command patterns; the patterns and line numbers, not
     the text (see [Risky command warnings](#risky-command-warnings)).
   - `pam.session.command_policy`: a command matched an SSH command rule; the
     rule and what was done, not the command (see
     [SSH command rules](#ssh-command-rules)).
9. **Moderate the sessions that need a second person.** An entry with
   `require_moderator` opens a session only while a moderator watches it.
   See [Moderated sessions](#moderated-sessions).

The entry form also shows, locked, what policy holds an external (vendor)
user's session to on every entry: a launch approval by their sponsor,
recording, the overlay, no clipboard, drive or printing, and no password
reveal. The form's own switches decide for everyone else.

## For users: getting a session

1. Open **My Apps & Network**. Your privileged connections appear
   alongside your apps.
2. Click **Connect**. If the entry needs approval, you'll see the request
   flow; otherwise the terminal or desktop opens right in the browser —
   nothing to install. An entry listed without **Connect** can be asked for:
   **Access Requests → Request Access → PAM Connection**, for a duration.
   Once the request is approved, Connect appears until the window ends.
   You are told when a request of yours is decided, and when the window is
   about to end and has ended (**Your access requests**). That holds for a
   launch approval too.
   A launch approval is spent by the launch it admits; a launch that fails
   before a session exists gives it back.
3. Need a credential itself (rare, discouraged)? **Reveal** is a separate,
   separately-granted, separately-audited action with checkout semantics —
   return it when done.
4. Your sessions, requests, and JIT elevations show under **My Access**;
   an admin (or an access-review revoke) can end them at any time.

`POST /api/v1/access/pam/sessions/{id}/end` cuts the session on the broker it
was launched on and then marks it ended; while the broker does not confirm, it
stays active (`session_not_ended`). An administrator can also end a session
whose broker is no longer configured; nothing is cut then, and the audit trail
says so (`broker_not_configured`).

A connect URL outlives its session. A broker connection that only an ended
session could have opened is cut by the lifecycle sweep within minutes
(`pam.session_connection_cut` in the audit trail), and the kill switch cuts
those of the user's sessions of the last 24 hours at once. Someone watching a
live session is left, and so is a connection OpenIDX has no session for.

Under the shared broker account (the default), the broker cannot tell two
people on the same entry apart, so their sessions on it end together:

- A user cannot end a session while another user has an active one on the same
  connection, opened or not (`session_shared`). It stays active, under every
  control, until both are closed or an administrator ends it.
- The kill switch, an administrator's end, a lapsed grant and every other end
  cut the whole connection. The other users' sessions on it end too
  (`shared_connection`) and they launch again. The kill switch does this for
  the connections the user had in the last 24 hours as well.
- A URL whose session has ended, opened again while someone else has an active
  session on the entry, is not cut by the sweep. The kill switch cuts it.

With per-user broker accounts, other users' sessions are not touched. A user's
own sessions on one entry still end together: when a user has launched an entry
twice, ending either session, by any control, cuts both, and the other one ends
with `shared_connection`.

Deleting an entry, or turning its overlay reach on or off, ends its live
sessions first. When one cannot be cut, nothing is changed. A session whose
broker is no longer configured is marked ended (`broker_not_configured`); if
that broker still runs, end the connection there.

The live-session list, and ending or watching one from it, cover the
administrator's own organization. A broker session OpenIDX has no record of,
or one that two organizations' records claim, is shown to an administrator of
the install only.

## Per-user broker accounts

With `GUACAMOLE_PER_USER_IDENTITIES=true`, each user's session is opened by a
broker account of their own, named `openidx-<broker>-<user id>`, that can open
only the connection being launched. Nobody is handed the shared broker token:
when the account cannot be set up, the launch is refused
(`broker_identity_unavailable`). An account of that name that OpenIDX has no
record of is not taken over; delete it on the broker and launch again. Accounts
made earlier keep their names, except one that is the broker's administrator or
whose password the broker refuses, which is replaced. A platform administrator
working in another organization has no account there, so their launch is
refused before anything starts (`broker_identity_other_organization`); no
approval is spent.

## Moderated sessions

An entry that requires a moderator opens a session only while a second
person is watching it. Tick **Require a moderator** on the entry in **PAM
Connections**, or set `require_moderator: true` on
`POST /api/v1/access/pam/entries` or `PUT .../entries/{id}`.

In the console, **Connect** on such an entry asks the user to ask for a
moderator, and connects once one has joined. The moderator's side is in
**Access Requests → Pending approvals**: the requests waiting for a moderator,
and the sessions the caller moderates, with **Watch** and **End**.

1. **The user asks for a moderator.** Connect answers `428` with
   `moderation_required` until one has joined. The user asks with
   `POST /api/v1/access/pam/moderation/request` and `{"entry_id": ...}`.
   Only a user who may connect to the entry can ask.
2. **A moderator joins.** That is an administrator, from
   `GET .../moderation/pending` and `POST .../moderation/{id}/join`. For an
   external user it can also be their sponsor, who is told of the request
   (`GET .../sponsored/moderation`, then `POST .../sponsored/moderation/{id}/join`
   with a fresh second factor). Nobody moderates their own session.
3. **The user connects** within 15 minutes of the join. One moderation
   admits one session, and the session records which moderation admitted it.
   Another session needs the moderator to join again.
4. **The moderator watches** that session read-only
   (`POST .../moderation/{id}/watch`, with a fresh second factor).
5. **Ending the moderation ends the session** on the broker
   (`POST .../moderation/{id}/end`), for the moderator or the user.
   - An end the broker did not take is finished by the lifecycle sweep, which
     ends a session whose moderation is over.
   - The kill switch ends the moderations a user asked for or moderates
     (`pam_moderations_ended`). So a session a severed moderator was watching
     ends too.

A path that runs no session a moderator could watch refuses a moderated
entry (`moderated_entry_needs_broker`):
- the browser SSH terminal;
- an SSH certificate;
- a temporary access link, at issuing and at redemption.

An entry cannot be both moderated and set to open in the browser terminal.
A Windows app on a moderated host waits for a moderator like a connect.
An update that leaves `require_moderator` out keeps it, and an entry that
opens no session, such as a website, cannot require one.

## External (vendor) users

An external user's session runs under fixed controls, whatever the entry or
the install's settings say:

- **Only what is open to their vendor.** When their vendor organization is
  on a closed list, they launch and see only the entries opened to it,
  whatever grant they hold (`external_target_not_open`).
- **Approved by their sponsor.** Every launch needs a launch approval, even
  on an entry that asks for none. The user asks for one with **Request
  access**. Their sponsor is told, finds it in **Access Requests → Pending
  approvals** (`GET /api/v1/access/pam/sponsored/entry-requests`) and approves or denies
  it (`POST .../sponsored/entry-requests/{id}/approve` or `/deny`, with a fresh
  second factor). An administrator who is not the sponsor can deny it but not
  approve it (`external_launch_needs_sponsor`). No administrator bypass
  applies to the external user, whatever roles their token claims.
- **Recorded.** The session is recorded, keystrokes included. Without
  `GUACAMOLE_RECORDING_PATH` the launch is refused
  (`external_recording_unavailable`).
- **On the overlay.** The entry's reach mode must be `ziti`, whatever
  `PAM_REQUIRE_ZTNA` says. A direct-reach entry and a website entry are
  refused (`ztna_required_direct_reach`, `ztna_required_website_entry`).
- **On its own broker connection and identity.** The session runs on a
  broker connection of its own, opened by a broker account that can open
  nothing else. That needs `GUACAMOLE_PER_USER_IDENTITIES=true`. Without it,
  or when the account cannot be set up at launch, the launch is refused
  (`external_broker_identity_required`) rather than handed the shared broker
  token, which opens every connection on the broker. When the account ends,
  the broker sweep (every 5 minutes) deletes the user's own connections,
  with the credential each holds, and then the broker account.
- **Hardened.** Clipboard in both directions, drive redirection, file
  transfer over the drive or SFTP, and printing are off. The entry's settings
  cannot turn them back on, or leave the screen, the pointer or touches out of
  the recording.
- **Watched by their sponsor.** When the session starts, the sponsor is
  told, and the session records when (`sponsor_notified_at`; empty when the
  sponsor switched that notification off). The sponsor lists their external
  users' live sessions in **Access Requests → Pending approvals**
  (`GET /api/v1/access/pam/sponsored/sessions`), watches
  one read-only (`POST .../sponsored/sessions/{id}/watch`) and ends one on the
  broker (`POST .../sponsored/sessions/{id}/end`), each with a fresh second
  factor. Watching and ending are audited (`pam.session_watched`,
  `pam.session_ended` with reason `sponsor_ended`).
- **Moderated by their sponsor.** On an entry that requires a moderator,
  the sponsor is told of the user's request and can join it as the moderator
  (see [Moderated sessions](#moderated-sessions)).
- **A working day at most.** The lifecycle sweep ends the session after 8
  hours, whatever grant it rides. With an idle timeout set in the PAM
  policy, a session that has had no keyboard, mouse or touch input for
  that long is ended too (see [Idle timeout](#idle-timeout)).
- **No credential in their hands.** Reveal and break-glass
  (`external_reveal_forbidden`), SSH certificates
  (`external_ssh_ca_forbidden`) and cloud keys
  (`external_cloud_jit_forbidden`) are refused. So is the browser SSH
  terminal, which records nothing (`external_recording_unavailable`).

The entry list and the broker status show an external user what their launch
will do: approval and recording on, no Reveal, and the overlay enforced. Each
refusal is audited: `pam.launch_denied`, `pam.reveal_denied`,
`pam.ssh_cert_denied`, `pam.cloud_jit_denied` and `pam.ztna.denied`, marked
`external`.

## Idle timeout

Set **Idle timeout (minutes)** in the PAM policy to end sessions nobody is
using. Every lifecycle tick (about a minute), openidx reads the end of each
active session's recording, where the broker writes the user's keyboard,
mouse and touch input with its own timestamps, and ends the session (reason
`idle_timeout`, audited as `pam.session_ended`) when the last input is older
than the timeout.

Limits, stated plainly:

- **Recorded sessions only.** A session that is not recorded leaves nothing
  to measure by and is never ended for idleness. External users' sessions are
  always recorded; record internal users' sessions in the policy for the
  timeout to cover them.
- **Output is not activity.** A command printing to the screen, or a video
  playing over RDP, does not keep a session alive. Only the user's input does.
- **When in doubt, keep it.** If a busy screen has pushed the last input out
  of the part of the recording openidx reads (the last 4 MiB), the session is
  left alone rather than guessed at.

## Risky command warnings

List regular expressions under **Risky command warnings** in the PAM policy,
one per line (for example `rm\s+-rf\s+/`, `DROP\s+(TABLE|DATABASE)`,
`sudo\s+su\b`). A couple of minutes after a recorded SSH session ends,
openidx reads its text transcript, removes the terminal's control sequences
and applies backspaces, and matches every line, ignoring case. A session with
matches raises:

- a `pam.risky_command` audit event with the matching lines (at most 20, each
  cut at 240 characters) and the total count;
- a `pam.session.risky_command` webhook with the patterns and line numbers
  only. The transcript's text does not leave openidx through a webhook.

Each session is scanned once. The count is kept on the session.

Limits, stated plainly:

- **It warns; it blocks nothing.** The command already ran. To stop a command
  before it runs, use [SSH command rules](#ssh-command-rules).
- **It reads what the terminal showed.** A command's output can match as
  well as the command, and a user who wants to hide a command (quoting, an
  alias, a script, a base64 pipe) can. Treat a warning as a reason to watch
  the recording, and silence as no proof.
- **SSH sessions that were recorded, only.** RDP and VNC sessions have no
  text transcript, and a session that was not recorded has none either.

## SSH command rules

Rules under **SSH command rules** on **Resources & Access > PAM Overview** are
checked on each command in a brokered SSH session, **before** it reaches the
target. They do not apply to RDP or VNC sessions.

A rule has:

- a match: the command starts with a text, or matches a regular expression
  (Go syntax, at most 300 characters);
- an action: **Block**, **Alert** (let it run and report it), **Require
  approval** (hold it until someone decides) or **Allow**;
- a priority. Rules are read lowest number first and the first match decides.
  A command no rule matches runs;
- a scope: every connection, one connection, a folder with its subfolders, or
  connections with a tag; and optionally only users with a role or in a group.
  Rules apply to administrators too.

For an allow-list, add **Allow** rules and then a **Block** rule with the
regular expression `.*` and a higher priority number.

The line is matched as written and as a shell would run it: each part of
`a; b && c | d` and of `$(...)`, without quoting and backslashes, with `sudo`,
`env`, `nohup` and similar in front skipped, by the program's name as well as
its path, and inside `sh -c` and `eval`. **Test a command** shows what the
saved rules would do with a line: those for every user, and with a connection
picked, those for that connection too.

### What the user sees

- **Blocked:** the line is cleared on the target and the terminal says so.
- **Approval:** the terminal waits. Administrators and the user's sponsor are
  notified and decide under **Access Requests → Pending approvals**. Nobody
  approves their own command, and an external user's command is approved by
  their sponsor only (an administrator can deny it). Ctrl-C cancels. With no
  decision in `PAM_SSH_APPROVAL_TIMEOUT_SECONDS` (120) it is refused.
- If the line cannot be read back from the screen while rules apply, or cannot
  be shown to an approver as it would run (too long, or with characters that do
  not show), Enter is not passed on.
- A paste of several lines is judged line by line. After a refused line or a
  cancelled approval the rest of that paste is dropped, and so is what is typed
  while a command waits (other than Ctrl-C).
- A line that runs an earlier one unseen (`!!`, `!name`, `^old^new`, `fc`) is
  refused. Recalling it with the arrow keys or Ctrl-R works.

Each match is a `pam.command_policy` audit event with the rule, the action,
the connection, the user, the session and the command, with recognisable
secrets masked. The sponsor is told, and the `pam.session.command_policy`
webhook carries the rule and the action but not the command.

### Setting up the gate for Guacamole sessions

The browser terminal needs no setup. Guacamole sessions go through a listener
in the access service:

| Setting | Meaning |
|---|---|
| `PAM_SSH_GATE_LISTEN_ADDR` | Where the gate listens, for example `:2222`. Empty turns it off. Do not publish the port. |
| `PAM_SSH_GATE_ADVERTISED_ADDR` | The `host:port` guacd uses to reach it, for example `access-service:2222`. |
| `PAM_SSH_GATE_ZITI_ADVERTISED_ADDR` | The same for the OpenZiti broker's guacd, for entries reached over the overlay. |
| `GUACAMOLE_PER_USER_IDENTITIES` | Must be `true`, so a one-time login is visible to one user only. |
| `ACCESS_SESSION_SECRET` | The gate's host key is derived from it and pinned in the connection given to guacd. |

The compose files set the two addresses; the Helm chart does so with
`pamBroker.enabled`, and has `pamBroker.perUserIdentities`. The card on the
PAM dashboard shows where rules can be enforced. **Where they cannot, an
entry with rules does not open**; entries without rules are not affected.

A full-screen program is recognised by the alternate screen it takes. Where the
client names a terminal type without one, such as guacd's default `linux`, the
gate tells the target `xterm`. While rules apply, each line pasted into such a
program waits a moment for the screen to settle (at most half a second), and
the first line after it waits for the shell's prompt; if none comes, Enter is
not passed on.

Through the gate, port, agent and X11 forwarding are refused, `exec` commands
are matched like typed ones, and SFTP is offered only where the entry allows
file transfer.

An SSH certificate (`POST /pam/connect/ssh`) is refused for an entry whose
rules bind the caller (`command_rules_need_broker`): it opens a login nothing
reads. A person who may reveal the entry's password can still use it past the
rules, so grant reveal sparingly.

The gate opens the connection to the target from the access service, not from
the broker's guacd. For an entry with direct reach, the access service must
therefore reach the target's address. For an entry on the overlay it dials the
entry's OpenZiti service. Before you rely on a rule, connect to an entry it
covers yourself.

### Limits

This is a guard-rail against mistakes and a way to be told about risky work,
**not a sandbox**. It reads command lines; it does not control what a program
on the target does. Scripts, editors' shell escapes, full-screen programs,
aliases, encoded commands and interpreters are outside it. So are the other
ways to the target (a session the access service does not broker, an SSH
certificate, a revealed or checked-out credential) and sessions that were
already open without rules when a rule was added; the
[threat model](https://github.com/mhmtgngr/openidx/blob/main/docs/THREAT-MODEL.md)
lists them. Give the account on the target only the rights it needs.

## The mental model

- **The vault owns credentials; people borrow reach.** A grant is to a
  *connection*, not to a password.
- **PAM grants are deliberately their own enforcement layer.** Ordinary
  app reach converges on application assignment; privileged access stays a
  separate, stricter decision (`pamEntryAllowed` at connect *and* reveal).
- **Everything lands in one audit trail** (`unified_audit_events`), so a
  user's privileged activity correlates with their logins and network
  circuits in one query — and one kill switch severs all of it.

## Going deeper

- [PAM maturity assessment](pam-maturity.md) — what is mature, credential rotation, what is out of scope, and rotation runbooks
- [Remote access lifecycle scenarios](https://github.com/mhmtgngr/openidx/blob/main/docs/remote-access-lifecycle-scenarios.md) — personas, RACI, four end-to-end scenarios
- [Remote support runbook](https://github.com/mhmtgngr/openidx/blob/main/docs/remote-support-runbook.md) — attended support with device-side consent
- [How the pillars interrelate](https://github.com/mhmtgngr/openidx/blob/main/docs/IAM_PAM_ZITI_INTERRELATION.md) — the seams between IAM, PAM and the overlay
