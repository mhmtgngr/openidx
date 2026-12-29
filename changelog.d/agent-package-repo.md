### Added
- **A signed apt and yum repository for the Linux agent.**
  `scripts/build-agent-package-repo.sh` turns released `.deb` and `.rpm` files
  into a repository any static web server can publish, signed with your own
  OpenPGP key. An agent release also carries it as a tarball when the
  `AGENT_REPO_GPG_KEY` secret is set. See
  `docs/runbooks/agent-package-repo.md`.
