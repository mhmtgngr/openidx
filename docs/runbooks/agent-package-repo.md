# Agent package repository (apt and yum)

`scripts/build-agent-package-repo.sh` turns a directory of released agent
`.deb` and `.rpm` files into a signed apt and yum repository. The result is
plain files: any static web server can publish it.

```
openidx-agent.asc                     the public key
apt/dists/stable/InRelease, Release, Release.gpg, main/binary-<arch>/
apt/pool/main/<arch>/*.deb
rpm/*.rpm                             copies, signed with the repository key
rpm/repodata/repomd.xml, repomd.xml.asc
```

The index files carry SHA-256 only. `Release` has a `Valid-Until`, 90 days by
default, after which apt refuses it.

The access service's `/downloads/` route serves single files from
`AGENT_DOWNLOADS_DIR`, not a directory tree, so it cannot publish the
repository. Use a web server of your own.

## Signing key

This is a key of its own. It is not the key that signs the agent's update
manifests.

Make it on a machine you trust. Keep the primary key offline, and give the
build only a signing subkey:

```sh
umask 077
export GNUPGHOME="$(mktemp -d)"
gpg --quick-gen-key 'Acme agent packages <packages@acme.example>' rsa4096 cert 3y
fpr=$(gpg --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10; exit}')
gpg --quick-add-key "$fpr" rsa3072 sign 1y

gpg --armor --export-secret-keys "$fpr"    > primary.key        # store offline
gpg --armor --export-secret-subkeys "$fpr" > repo-signing.key   # for the build
gpg --fingerprint "$fpr"                                        # publish this
```

Give the key a passphrase. Do not commit either file.

A key or subkey that has expired is refused by the machines that use the
repository, so put its expiry date in your calendar.

## Build

First check that the packages are the released ones
([agent-linux-macos.md](https://github.com/mhmtgngr/openidx/blob/main/docs/runbooks/agent-linux-macos.md#verifying-a-release-by-hand)):

```sh
gh release download agent-vX.Y.Z --dir release --pattern '*.deb' --pattern '*.rpm' --pattern 'SHA256SUMS*'
# cosign verify-blob ... SHA256SUMS, then:
(cd release && sha256sum *.deb *.rpm | sed 's/ \*/  /' | grep -vxFf SHA256SUMS && echo 'STOP: not in SHA256SUMS')
```

The last command must print nothing. It names every package that the signed list
does not hold, also one that was added to the release later, because the
repository key signs whatever is in the directory.

Then build. You need `gpg`, `apt-utils`, `createrepo-c` and `rpm` (Debian or
Ubuntu package names):

```sh
REPO_GPG_KEY_FILE=repo-signing.key REPO_GPG_PASSPHRASE="$passphrase" \
  scripts/build-agent-package-repo.sh release repo-X.Y.Z
```

| variable | meaning |
|---|---|
| `REPO_GPG_KEY_FILE` or `REPO_GPG_KEY` | the secret key: a file, or its text. Exactly one. |
| `REPO_GPG_PASSPHRASE` | its passphrase |
| `REPO_SUITE` | apt suite, default `stable` |
| `REPO_VALID_DAYS` | days until apt refuses the `Release`, default 90 |

The repository holds what is in the directory. Put older releases there too if
machines must be able to install them. Publish a beta in a directory of its own,
with `REPO_SUITE=beta`.

The `.rpm` files in the tree carry a signature that the released files do not,
so their SHA-256 differs from the one in the release's `SHA256SUMS`.

### From the release workflow

With the secrets `AGENT_REPO_GPG_KEY` (the text of `repo-signing.key`) and
`AGENT_REPO_GPG_PASSPHRASE` in the `release-signing` environment, an agent
release also carries `openidx-agent-repo-<version>.tar.gz`: the tree for that
release's packages. The job waits for the environment's reviewer, like the
signing job before it, so such a release asks for a second approval. Without the
key secret it does not run. Pull requests never run it.

Its `Valid-Until` counts from the release, and nothing signs it again. To serve
a repository for longer, build it yourself as above.

## Publish

Copy each build to its own directory and move a symlink, so that a client never
reads half of two builds:

```sh
mkdir /srv/packages/repo-X.Y.Z
tar -xzf openidx-agent-repo-X.Y.Z.tar.gz -C /srv/packages/repo-X.Y.Z   # or copy your build here
ln -s repo-X.Y.Z /srv/packages/openidx.new
mv -T /srv/packages/openidx.new /srv/packages/openidx
```

```nginx
server {
    listen 443 ssl;
    server_name packages.acme.example;
    # ssl_certificate ...;
    location /openidx/ {
        alias /srv/packages/openidx/;
        add_header Cache-Control "no-cache";
    }
}
```

Serve it over HTTPS. **Build and publish again at least every 90 days** (or your
`REPO_VALID_DAYS`), even when there is no new release, or apt stops updating
from it. `Valid-Until` is an apt field; `repomd.xml` has no expiry.

## Add the repository

Get the public key once, and compare its fingerprint with the one you were given
by another route than this web server. Do not use `apt-key`: it trusts a key
for every repository on the machine.

### Debian, Ubuntu

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://packages.acme.example/openidx/openidx-agent.asc \
  -o /etc/apt/keyrings/openidx-agent.asc
gpg --show-keys --with-fingerprint /etc/apt/keyrings/openidx-agent.asc
sudo tee /etc/apt/sources.list.d/openidx-agent.sources >/dev/null <<'SOURCES'
Types: deb
URIs: https://packages.acme.example/openidx/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/openidx-agent.asc
SOURCES
sudo apt-get update
sudo apt-get install openidx-agent
```

### RHEL, Rocky, Fedora

```sh
sudo curl -fsSL https://packages.acme.example/openidx/openidx-agent.asc \
  -o /etc/pki/rpm-gpg/RPM-GPG-KEY-openidx-agent
gpg --show-keys --with-fingerprint /etc/pki/rpm-gpg/RPM-GPG-KEY-openidx-agent
sudo tee /etc/yum.repos.d/openidx-agent.repo >/dev/null <<'REPO'
[openidx-agent]
name=OpenIDX agent
baseurl=https://packages.acme.example/openidx/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openidx-agent
REPO
sudo dnf install openidx-agent
```

`gpgcheck` checks each package's signature, `repo_gpgcheck` the index. Keep
both on. On first use dnf shows the key and asks you to accept it.

## Who updates a machine

The package turns on the agent's own update channel: every 6 hours
`openidx-agent-update.timer` installs what the signed feed names, under the
organization's pause, pin and rollout
([agent-updates.md](agent-updates.md#linux-packages)). apt and dnf know nothing
of those. Pick **one** of the two for each machine.

### The agent's channel (the default)

Use the repository for the first install only, and keep the package manager off
the package afterwards.

Debian, Ubuntu, in `/etc/apt/preferences.d/openidx-agent` (after the install):

```
Package: openidx-agent
Pin: release o=OpenIDX
Pin-Priority: -1
```

RHEL family: add `excludepkgs=openidx-agent` to the section in
`/etc/yum.repos.d/openidx-agent.repo`.

Do not use `apt-mark hold` for this: the agent installs with `dpkg -i`, which
installs over a hold and clears it.

### The repository

For machines that your own patching updates. Turn the agent's update timer off:

```sh
sudo systemctl mask --now openidx-agent-update.timer
```

`mask`, not `disable`: the package enables the timer again at every upgrade, and
cannot enable a masked one.

The console's pause, pin and rollout then do not apply to that machine: what you
publish is what it gets, so publish a version when you want it installed. The
agent still reports its version, and may report an update as `available`.
`unattended-upgrades` does not take packages from this repository until you add
`"o=OpenIDX";` to `Unattended-Upgrade::Origins-Pattern`.

## Changing the key

Machines trust the copy of the public key they were given. A new key reaches
them only when you put it there, so do that **before** the first build that
signs with it.

**New signing subkey** (before the old one expires, with the primary key):

1. `gpg --quick-add-key "$fpr" rsa3072 sign 1y`, then `gpg --armor --export "$fpr"`.
2. Put that public key file on every machine. On the RHEL family also remove the
   imported copy (`rpm -qa 'gpg-pubkey*'`, then `sudo rpm -e <name>`) and run
   `sudo dnf clean all`, so that the new file is read.
3. Export the secret subkeys again, replace the build's key, build and publish.

**New primary key** (the old one is expiring, or lost):

1. Give machines both public keys: for apt, one file made with
   `gpg --armor --export <old> <new>`; for dnf, both files on the `gpgkey=` line.
2. Build from the released packages with the new key and publish.
3. Remove the old key from the machines.

If the signing key was disclosed, do not wait: revoke it, publish with a new
one, and remove the old key from every machine. Until a machine has lost the old
key, it still accepts what that key signs.

## Test

`sudo bash scripts/build-agent-package-repo.test.sh` builds a repository from
small fake packages with keys it makes and throws away, and checks with real apt
and dnf that it is accepted, and that a changed package, a changed index,
another key or an expired `Release` is refused. CI runs it on code changes.
