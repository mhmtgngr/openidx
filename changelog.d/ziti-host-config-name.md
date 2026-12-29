### Fixed
- **A route's OpenZiti host configuration has one name.** Provisioning named it
  `openidx-host-<service>` while removal and the Explain view looked for
  `<service>-host`, so removing a route's overlay service left the
  configuration behind. It is now `<service>-host`, and removal also deletes one
  under the earlier name.
