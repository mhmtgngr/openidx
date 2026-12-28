### Security

- The PAM policy's "require approval" and "record every session" now also bind
  the browser SSH terminal, SSH certificates and Windows application launches.
  They bound only an entry's Connect. `PAM_DEVICE_GATE` binds all three too.

### Upgrade notes

- Where the PAM policy records every internal session, which is the default for
  a new organization, the browser SSH terminal and SSH certificates are refused,
  because neither records. The console opens such an entry through the session
  broker. To keep using them, turn recording off in the policy and on per entry.
