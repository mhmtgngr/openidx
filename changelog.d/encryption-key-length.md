### Security
- **Production refuses an `ENCRYPTION_KEY` that is not exactly 32 bytes.** A
  longer key used to pass the start check, and the services then stored secrets
  unencrypted with only a warning. The Helm chart refuses such a key before it
  changes anything. **Before you upgrade,** check yours with
  `printf %s "$ENCRYPTION_KEY" | wc -c`; the operator guide explains how to
  replace one of another length.
