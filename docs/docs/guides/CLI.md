# Using OpenIDX from the command line

The `openidx` command signs you in to your OpenIDX server and lets you see your
applications and access requests and connect over SSH. Build it with
`go build -o bin/openidx ./cmd/openidx`, or `make build-cli`.

## Sign in

```bash
openidx login --server https://openidx.example.com
```

The server's address must be its issuer (the `issuer` value of
`/.well-known/openid-configuration`). `https` is required; `http` is accepted
for this machine only.

Your browser opens the server's own sign-in page, second factor included. The
command waits for the answer on a port of `127.0.0.1` chosen for that one
sign-in (authorization code with PKCE S256, with `state` and `nonce` checked).
On a machine without a browser add `--no-browser` and open the printed address
in a browser **on the same machine**, for example through a forwarded display:
the answer goes to `127.0.0.1` and cannot reach another computer.

`openidx whoami` shows who is signed in. `openidx logout` revokes the tokens at
the server and removes them; if the server cannot be reached they are still
removed from this machine, and the command says they were not revoked.

## Where the tokens are

In `openidx/credentials.json` under your configuration directory
(`~/.config` on Linux, `~/Library/Application Support` on macOS, `%AppData%` on
Windows), mode `0600` in a directory of mode `0700`. A file other accounts can
read is refused. On Windows the file has the permissions of your profile
folder. The refresh token is replaced each time it is used; a sign-in unused for
14 days, or 90 days old, ends.

## Applications and access requests

```bash
openidx apps
openidx requests
openidx requests create --type role --name auditor --reason "quarterly review" --duration 8h
openidx requests create --type pam_entry --id <entry id> --duration 1h
```

Add `--json` to any of these for output a script can read.

## SSH

```bash
openidx ssh build-box                       # an SSH entry, by name or id
openidx ssh deploy@build.example.com        # a host that has an entry
openidx ssh build-box -- uptime             # run one command
```

Each call generates a key, asks the server for a certificate for it that lasts
5 minutes (`--ttl`), runs your system's `ssh` with both, and removes them when
`ssh` ends. The private key is not sent anywhere. The host must trust the
organization's SSH CA, and `ssh` checks the host's key as it always does.

The server does not issue a certificate for an entry whose sessions have to
pass through OpenIDX: one with SSH command rules, recording or a moderator.
Open those in the web console. An entry that needs approval needs an approved
request for each connection: ask for one with **Request access** on the entry in
the web console. (`openidx requests create --type pam_entry` asks for connect
access to an entry you can see but not open.) Where the server asks for a fresh
second factor, run `openidx login --fresh --server <url>` first; it needs an
authenticator app, a passkey or a push device on your account.

## For administrators: the OAuth client

The command uses the public client `openidx-cli`, seeded in the default
organization with the redirect address `http://127.0.0.1/callback`. A public
client's loopback address registered **without a port** is accepted on any port
(RFC 8252 §7.3); an address with a port, or `localhost`, matches exactly.
Delete or change the client to stop or limit command-line sign-ins.

Another organization registers its own client and its users pass
`--client-id <id>`:

| Setting | Value |
|---|---|
| Type | public, PKCE required |
| Redirect URI | `http://127.0.0.1/callback` |
| Grant types | `authorization_code`, `refresh_token` |
| Scopes | `openid profile email offline_access` |
| Access to OpenIDX APIs (`api_access`) | on |
