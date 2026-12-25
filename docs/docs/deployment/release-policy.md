# Release and support policy

What a version number of OpenIDX promises, how often there is a new one and how
long it gets fixes. This policy starts with v2.0.

## How often

- **A minor release each month** (v2.1, v2.2, …). A month with nothing worth
  upgrading for has none.
- **A patch release when one is needed** (v2.0.1), for a security fix or a bug
  that has no reasonable workaround. A patch contains fixes only.
- **A release candidate** (v2.0.0-rc.1) comes before a major release. It is for
  testing. `stable` and the shorter image tags never point at one.

## How long

| Line | Gets | Until |
|---|---|---|
| **Long-term support (LTS)**, the first is v2.0 | Security fixes, and fixes for data loss | 12 months after its first release |
| The latest minor release | All fixes | The next minor release |
| Any other release | Nothing; upgrade | |

Security fixes for the LTS line are released together with those for the latest
minor. No fix is backported to 1.x once v2.0 is out. [SECURITY.md](https://github.com/mhmtgngr/openidx/blob/main/SECURITY.md)
lists the lines that have support today.

**Which one to run.** The LTS line, if you want to upgrade rarely. The latest
minor, if you want new features and can upgrade monthly.

## What the number means

OpenIDX follows [Semantic Versioning](https://semver.org). A change is
**breaking** when an install that worked has to do something to keep working.
Breaking changes wait for a major release, in these four places:

| | Stays compatible within a major version | May change in any release |
|---|---|---|
| **API** | Paths, fields and error codes described in [`api/openapi`](https://github.com/mhmtgngr/openidx/tree/main/api/openapi), and the OAuth, OIDC and SCIM endpoints | New fields and endpoints, the wording of messages, endpoints that are not in those files. Ignore fields you do not know |
| **Configuration** | Names of environment variables, what their values mean, and defaults | New variables with a default that changes nothing |
| **Database** | A minor or patch release migrates by itself, in place, without losing data | Tables and columns. The schema is not an interface: use the API |
| **Helm chart** | Keys in `values.yaml` and their defaults; an upgrade with your own values file renders | New keys, and what the templates render |

The console's pages, the text of logs, metrics whose description says
experimental, and anything the documentation calls a preview are not covered.

**One exception: security.** A fix for a vulnerability may break something in a
minor or patch release when there is no compatible way to close it. The release
notes then say so first, with what to do.

## Deprecation

Something that is going away is announced under **Deprecated** in the release
notes, with its replacement. It keeps working for the rest of that major version,
and for at least three months.

## Where changes are written

- **Release notes**, one page for each minor or major release: what changes for
  you and what to do before you upgrade. [v2.0](../releases/v2.0.md)
- **[CHANGELOG.md](https://github.com/mhmtgngr/openidx/blob/main/CHANGELOG.md)**:
  every change. Releases before v1.53 are in
  [the archive](https://github.com/mhmtgngr/openidx/blob/main/docs/archive/CHANGELOG-1.x.md).

How to upgrade: [Upgrading](upgrading.md).
