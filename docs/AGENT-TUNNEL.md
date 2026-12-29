# The agent's network tunnel (OpenZiti ziti-edge-tunnel)

The OpenIDX agent can give every application on a device the overlay services
that device may reach, the way a VPN client does, without a VPN. It does this by
running the official OpenZiti tunneler, `ziti-edge-tunnel`, with the device's
own overlay identity. This page says what is bundled, how to turn it on, and how
to find out why it is not working.

## What it does

Since v1.42.0 every enrolled agent has an OpenZiti identity of its own,
`dev-<agent_id>`, whose attributes the server keeps in step with the person's
groups and applications and with the device's own compliance (see
`internal/access/device_identity.go`). The agent stores that identity at
enrolment as `ziti-identity.json` in its config directory.

When the tunnel is on, the agent:

1. finds the tunneler binary: `tunnel.binary_path` if set (an absolute path),
   otherwise the one installed beside the agent or in
   `/usr/local/lib/openidx-agent/`. `PATH` is never searched: the agent runs as
   LocalSystem or root, and a PATH lookup with those privileges runs whatever an
   ordinary account managed to put in a PATH directory. Whichever file is found
   must pass a trust check, or it is not run (see "Who can choose the binary");
2. copies the device identity into `<config dir>/tunnel/identities/dev-<agent_id>.json`
   (owner-only permissions; any other `dev-*.json` there, left by an earlier
   enrolment, is removed);
3. runs `ziti-edge-tunnel run --identity-dir <that directory> -P openidx` and
   restarts it when it exits, waiting 2 s after the first exit and doubling the
   wait for each exit in a row, up to 2 minutes; a run that lasted 2 minutes
   resets the count;
4. every 15 seconds asks it how it is doing with
   `ziti-edge-tunnel tunnel_status -P openidx`, and, when that does not answer,
   dials `tunnel.probe_address` if one is configured;
5. reports the result to the server in every posture report and shows it in
   the tray.

`-P openidx` gives the tunneler's command socket a name of its own, so a second
tunneler on the machine (Ziti Desktop Edge, for example) is never mistaken for
the agent's, and the status command never stops to ask which one was meant.

When the tunnel is turned off, the agent stops the tunneler and deletes the
identity copy.

## What is bundled

| Package | Tunneler | Where it goes |
|---|---|---|
| Windows MSI | `ziti-edge-tunnel.exe` and `wintun.dll` (the Wintun driver it creates its adapter with) | `%ProgramFiles%\OpenIDX\`, beside `openidx-agent.exe` |
| deb / rpm (amd64, arm64) | `ziti-edge-tunnel` | `/usr/local/lib/openidx-agent/ziti-edge-tunnel`, plus the unit `/usr/lib/systemd/system/openidx-tunnel.service` (not enabled) |
| macOS | not bundled yet | the agent reports `not_installed` |

The version is pinned in `.github/workflows/windows-client-build.yml` (top-level
`env:`): `ziti-edge-tunnel` v1.18.7, the latest stable release of
`openziti/ziti-tunnel-sdk-c` when this was written, with the SHA-256 of each
release asset. The build downloads the assets, checks each against its pinned
SHA-256, and bundles them only when they match. A release build that cannot
verify them fails; any other build is packaged without the tunneler, with a
warning, as builds were before. The `bundle_tunneler` input of a dispatched
run turns bundling off. To move the pin, change the version and all three
hashes together; `gh release view <tag> -R openziti/ziti-tunnel-sdk-c --json assets`
lists the digests.

On Windows the MSI does not register the tunneler as a service. It runs as a
child of the OpenIDX Agent service, which runs as LocalSystem. A child in a job
object that kills it with its parent was the simplest arrangement that is also
robust: one code path starts, restarts and stops it; it lives exactly as long as
the agent; the agent service's own restart-on-failure covers both; and an agent
that crashes cannot leave a tunneler behind holding the adapter and the command
pipe for the next one to collide with.

## Turning it on

The tunnel is off by default. Either of these turns it on:

- **For an organization:** the server sends `org_network_policy.always_on: true`
  in the agent's config (`/agent/config`) or in the response to a posture report.
  The agent honours the field when the server sends it and ignores its absence,
  so an older server leaves the device's own setting in charge. `always_on: false`
  does not turn off a device whose own setting is on.
- **For a device:** in `agent.json` (`%ProgramData%\OpenIDX\agent\agent.json` on
  Windows, the agent's `--config-dir` elsewhere):

  ```json
  "tunnel": {
    "enabled": true
  }
  ```

  and restart the agent service.

Other settings in the same object:

| Setting | Meaning |
|---|---|
| `binary_path` | Run this tunneler instead of the bundled one. |
| `mode` | `child` (the agent runs the tunneler), `external` (systemd runs it; the agent only writes the identity and reads the status) or `auto` (the default: `child` when the agent runs as LocalSystem or root, `external` otherwise). |
| `probe_address` | A `host:port` reachable only through the tunnel. When the tunneler's command socket does not answer, a TCP connection to it counts as healthy. |

### Who can choose the binary

The agent runs the tunneler with LocalSystem or root privileges, so:

- **The `tunnel` object is obeyed only from a trusted `agent.json`.** The file
  must pass the check `plugin_dir` passes (`ConfigTrusted`: on Unix not writable
  by group or others; on Windows owned by, and writable only by, SYSTEM,
  Administrators or TrustedInstaller), and so must the directory that holds it.
  If either fails, the whole object, `enabled` included, is ignored, and the
  agent logs why.
- **The binary must be one only an administrator could have put there.** On
  Linux the file and every directory above it must be owned by root (or by the
  account the agent runs as) and not writable by group or others; symlinks are
  resolved first. On Windows it must be under the native Program Files folder
  (known-folder API), and the file and every folder up to and including
  Program Files must pass the plugin owner/permission check: owner SYSTEM,
  Administrators or TrustedInstaller, and no write, delete, WRITE_DAC or
  WRITE_OWNER grant to anyone else (deny entries narrow, inherit-only entries
  are skipped, entries the check cannot evaluate refuse). `wintun.dll`, which
  the tunneler loads from its own folder, must be there and passes the same
  check. A binary that fails is reported and not run; the agent does not try
  the next location instead.
- **What runs is what was checked.** The agent opens the binary once and keeps
  it open while it uses it. On Linux it is opened without following a link,
  its owner and mode are read from the open file, and it is executed through
  that open file (`/proc/self/fd/N`), so swapping the path afterwards changes
  nothing. On Windows the tunneler and `wintun.dll` are held open without
  write or delete sharing, so neither can be changed, deleted or renamed while
  held, and each handle's final path must be the path that was checked.
- **What runs is the build's own tunneler.** A release build pins the bundled
  tunneler by SHA-256 (`PinnedBinarySHA256`, set with `-ldflags -X`): the
  Windows job pins `ziti-edge-tunnel.exe`, and `make package-linux` (via
  `build-all`) hashes `ziti-edge-tunnel-linux-<arch>` and pins each Linux agent
  build to the tunneler of its own architecture, so the amd64 and arm64
  packages each refuse the other's binary. The Linux build fails if a tunneler
  cannot be hashed or the pin is missing from the built agent (`go version -m`),
  so no package that carries the tunneler is built unpinned. The held file is
  hashed when opened and again before every start; a mismatch, or a file that
  changed after its check, is refused and the tunnel reports `degraded` with a
  detail naming the pin. This applies to any binary the agent runs, including a
  `binary_path` override, so a pinned build runs only the tunneler it shipped
  with. A development build (no pin) keeps the ownership, permission and
  held-file checks. In `external` mode systemd starts the tunneler, not the
  agent, so the pin is not applied there; the packaged unit runs the file the
  package manager installed.
- **The server cannot choose a binary or an argument.** `org_network_policy`
  turns the tunnel on or off and gives the ranges the direct-access block
  covers (parsed as IP prefixes before they reach nft; anything else refuses
  the whole set), and nothing else. The arguments
  (`run --identity-dir <dir> -P openidx`) and the identity directory are fixed.
- **The identity file name comes from the agent id**, which the server issued,
  so the id must match `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`; the agent refuses to
  write the identity otherwise, and it refuses an identity directory that is a
  symlink.

### Linux

The agent needs root (CAP_NET_ADMIN) to open a TUN device. When it runs as root
it runs the tunneler itself, as on Windows. `deploy/openidx-agent.service`
runs the agent as the unprivileged `openidx-agent` user, so there the agent
runs in `external` mode and the tunneler runs from the packaged unit:

```sh
sudo systemctl enable --now openidx-tunnel.service
```

The unit loads identities from `/var/lib/openidx-agent/tunnel/identities`, the
directory an agent with `--config-dir /var/lib/openidx-agent` writes to. If the
agent uses another config directory, edit both. The unit does not start while
that directory is empty.

In `external` mode the agent reads the tunneler's status through its command
socket under `/tmp/.ziti`, which the tunneler creates as root, owned by group `ziti` when that group exists.
An agent with `PrivateTmp=true` (as in `deploy/openidx-agent.service`) cannot
see that directory, and one outside the `ziti` group cannot open the socket.
Either run the agent with `PrivateTmp=false` and in the `ziti` group, or set
`tunnel.probe_address`; otherwise the agent reports `degraded` even when the
tunnel works.

## The organization's network policy

The Network Resources page's **Network policy** (`org_network_policy`) reaches
an active agent (never a pending or suspended one) as `org_network_policy` in `/agent/config` and in the answer to every
posture report:

```json
"org_network_policy": {
  "always_on": true,
  "split_tunnel": true,
  "block_direct_corporate_cidrs": true,
  "corporate_cidrs": ["10.0.0.0/16", "192.168.1.7/32"],
  "version": "3f1c0a9e5b7d2c44"
}
```

`corporate_cidrs` are the CIDRs and IP-address hosts of the organization's
enabled network resources (DNS names cannot be blocked by address), sent only
while the block is on. `version` is a digest of everything above; the agent
reports it back once applied.

| Switch | Windows | Linux, agent as root | Linux, agent unprivileged (`external`) | macOS |
|---|---|---|---|---|
| Always on | Enforced: tunnel on, restarted on exit | Enforced | Enforced (identity written; the unit runs the tunneler) | No tunneler bundled: `not_installed` |
| Split tunnel | Always split | Always split | Always split | — |
| Full tunnel (split off) | Not enforced: gap `full_tunnel` | Not enforced: gap `full_tunnel` | Not enforced: gap `full_tunnel` | Gap `full_tunnel` |
| Block direct corporate access | Not enforced: gap `block_direct` | Enforced with nftables | Not enforced: gap `block_direct` | Gap `block_direct` |

- **Always on** has no user override: the tray offers no off switch, and
  `agent.json` (administrators only) cannot turn off what the policy turned on.
- **Split tunnel** is how `ziti-edge-tunnel` works: it intercepts only the
  addresses of the services this device may dial. A full tunnel would need an
  overlay service that carries all traffic to an egress router, which OpenIDX
  does not configure, so a policy with split tunnel off is reported as the gap
  `full_tunnel` rather than claimed.
- **Block direct corporate access** loads an nftables table, `inet
  openidx_direct`, whose output and forward chains reject traffic to the
  corporate ranges unless it leaves through the tunneler's interface
  (`ziti0`, `ziti1`, ...) or comes from a process running as root. Root is let
  through because the tunneler and the agent must reach the controller and the
  routers wherever they are, and because root could remove the table anyway.
  The table is replaced in one transaction, removed when the policy turns the
  block off, and left in place when the agent stops (a reboot clears it). A DNS
  server inside a blocked range is reachable only through the overlay, so make
  it a network resource first. Windows would need a WFP filter with a
  per-application exemption for the tunneler, and macOS a pf anchor; until
  then those devices report the gap `block_direct`.

The Agent Fleet page shows **Policy applied** or **Policy pending** beside each
device's tunnel state, and the Network policy card counts the devices that run
the current version.

## What the server and the tray see

Each posture report carries:

```json
"tunnel_status": {
  "state": "connected",
  "version": "v1.18.7",
  "last_seen": "2026-10-10T12:00:00Z",
  "services": ["erp-web", "rdp-finance"],
  "mode": "split",
  "policy_version": "3f1c0a9e5b7d2c44",
  "policy_gaps": ["block_direct"],
  "last_error": ""
}
```

`mode`, `policy_version`, `policy_gaps` and `last_error` are sent once the
server has delivered a versioned policy. `policy_version` is left out while
applying the policy failed; `last_error` then says why (otherwise it carries
the reason the tunnel is degraded or not installed). The server stores
`connected` as `up` and `degraded` as `down`; `off` is not counted as down.

| `state` | Meaning |
|---|---|
| `connected` | The tunneler runs and the device identity is active on the overlay (or the probe connected). |
| `degraded` | The tunnel should be on and is not fully working: starting, restarting after an exit, the identity not loaded or waiting for authentication, the command socket not answering, or no device identity to give it. |
| `off` | The tunnel is not enabled for this device. |
| `not_installed` | The tunnel is enabled and no tunneler binary was found. |

`last_seen` is when the tunneler last answered (`null` if it never has).
`services` are the services the identity may dial, sorted. An agent that
supervises no tunnel (one older than this feature) sends no `tunnel_status`.

On Windows the tray shows **Network: Connected · N services**, **Degraded**,
**Off** or **Not installed**. Its submenu lists the intercepted services, and,
when the tunnel is not connected, the reason first.

## Troubleshooting

- **For one application that does not open**, run
  `openidx-agent doctor --app <service>`: it uses the device's own identity to
  check the controller, the service, the right to connect and the terminator,
  then opens a connection, and stops at the first step that fails.
- **Start with `openidx-agent doctor`.** It checks, on the device alone and
  without the server's help, the agent's setup, the path to the server (name
  lookup, connection, TLS, proxy, clock), the device's Ziti identity, the agent
  service and the tunnel, and says in English or Turkish (`--lang en|tr`) what
  is wrong and what to do. `--fix` applies the repairs that are safe to repeat
  (clear the name lookup cache, restart the agent service; the second needs
  administrator / root) and checks again. `--json` prints the diagnostic
  bundle and `--export <new file>` saves it to hand to IT; the bundle holds no
  token, key or proxy password. Exit status: 0 no problem, 1 a problem found,
  2 the check itself failed. An ordinary user on Linux cannot read the agent's
  settings, and there the tunnel's state is not visible to the command yet:
  run it as root for the full picture. The Windows tray offers the same check
  as **Why can't I connect?**. When something is wrong the output ends with a
  support code (`OX1-…`) that names the failed checks and nothing else, for a
  user to read to IT when the device cannot reach the server.
- **Logs.** The agent logs every state change with its reason (logger
  `tunnel`). In `child` mode the tunneler's own output goes to
  `<config dir>/tunnel/ziti-edge-tunnel.log`, moved to `.log.1` at 10 MB. In
  `external` mode: `journalctl -u openidx-tunnel`.
- **Ask the tunneler directly.** As an administrator / root:
  `ziti-edge-tunnel tunnel_status -P openidx` prints the same answer the agent
  reads.
- **`not_installed`.** The package was built without the tunneler, the binary
  was removed, or `tunnel.binary_path` names a file that is not there or not
  executable. The agent does not fall back from a `binary_path` that is wrong.
- **"the tunneler binary is not safe to run".** The file or a directory above it
  can be written by an account other than root/Administrators; the message
  names which. Fix the permissions (`chmod go-w`, or `icacls`).
- **`degraded`, "this device has no enrolled Ziti identity".** The device
  enrolled without an overlay identity (the server issued no Ziti enrolment, or
  enrolling it failed). Enrol the device again.
- **`degraded`, "identity … is waiting for authentication".** The identity
  needs MFA or an external sign-in on the overlay; the tunneler cannot complete
  it unattended.
- **`degraded`, "the tunneler exited …; waiting to restart it".** It is
  crash-looping; its log says why. A common cause on Windows is another
  program holding a Wintun adapter of the same name; on Linux, no root.
- **Applications open by address but not by name next to a VPN client.** The
  doctor shows a warning, "Tunnel name lookup" (`DNS_INTERCEPTED`). Some VPN
  clients enforce their own DNS with a network driver that answers every UDP/53
  question on the machine, whatever address it was sent to: GlobalProtect
  answered NXDOMAIN to 8.8.8.8, to the router and to the tunneler's resolver
  (100.64.0.2) alike, and logged `EnforceDns is enabled`. The question never
  reaches the tunneler, so names of tunneled applications do not resolve, while
  the connection itself (and an application given by address) works. The doctor
  finds this by asking an address nobody on the device owns
  (`100.64.0.77:53`): nothing legitimate answers there, so any reply is a driver.
  TCP/53 is not intercepted. Two fixes: set the organization's **name
  resolution** to `agent` (below), or, on the VPN side, exempt the tunneler's
  DNS range (100.64.0.0/10) from the DNS enforcement, or define the resource by
  address instead of name.
- **Name resolution by the agent** (Windows, organization setting
  `name_resolution: agent`). The server gives each single-name network resource
  a stable overlay address, a *pin* from 100.127.0.0/16, that the service
  intercepts next to its name, and sends this device the name/pin/service
  triples it may dial. The agent then answers those names itself: a small DNS
  responder on `127.64.0.2:53` (UDP and TCP; an A record for a pinned name,
  "no data" for other types of it, REFUSED for everything else, nothing
  forwarded), and one NRPT rule per name (comment `Added by openidx-agent`)
  that replaces the tunneler's rule for that name. Loopback is not reached by
  the VPN's DNS enforcement (measured with GlobalProtect through the system
  resolver). It will not claim a name it cannot prove: it first routes a
  reserved probe name (`openidx-selftest.invalid`) to its responder and
  resolves it the way an application would; if the answer does not come from
  the agent (a client that blocks loopback DNS too), nothing else is touched,
  the device reports the gap `name_resolution`, and the check repeats every two
  minutes. It answers a pin only while the tunneler lists the pin's service
  among those this device may dial, never the server the agent reports to, and
  only names and addresses that pass a strict check (no wildcards, no address
  outside the pool). When the tunnel goes down or the setting goes back to
  `tunnel` the rules are removed (and the tunneler's put back if it is up);
  `tunnel-cleanup` and the next start remove what a crash left. Wildcard and
  multi-name resources have no pin and stay with the tunneler's DNS.
- **Two tunnelers.** The agent's runs with `-P openidx`; anything else on the
  machine uses its own socket and is left alone. Both may intercept the same
  addresses if they are given overlapping identities.

## Not yet verified

These parts were built from the tunneler's source and its documentation and
tested with a stand-in binary, not against a live controller:

- the exact `tunnel_status` JSON a running v1.18.7 tunneler returns (read from
  `programs/ziti-edge-tunnel/include/model/dtos.h` at that tag);
- the MSI with the tunneler on a Windows machine (the CI build checks that the
  files are in the MSI and that `ziti-edge-tunnel.exe version` runs from it, not
  that it opens an adapter);
- whether the Wintun adapter and DNS (NRPT) rules are cleaned up when the agent
  stops the tunneler on Windows, where it can only be killed, not asked to stop;
- the direct-access block's nft script against a live nftables: its shape is
  unit-tested, and `TestDirectBlockScriptParses` checks it with `nft -c` only
  when the tests run as root.
