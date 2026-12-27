### Security

- The agent's update manifest expires, and agents refuse one that has. Someone
  who controls the update feed can no longer hold a fleet on an old version by
  serving an old, correctly signed manifest. A release signs for 90 days, the
  box mirror for 7 days on each answer, and the new *Agent Channel Refresh*
  workflow signs the GitHub channel again each month.
- Only release builds of the agent read the code-signing key, in the
  `release-signing` environment. Pull-request builds are unsigned.

### Upgrade notes

- Agents of this release refuse a channel manifest without `expires` and
  `signature_v2`. If your devices update from the box mirror, upgrade the server
  before the agents. If you publish your own manifests, add both fields
  (`docs/runbooks/agent-code-signing.md`).
- Create the `release-signing` environment with a required reviewer and move the
  two `WINDOWS_CERT_*` secrets into it.
