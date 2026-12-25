# Secret rotation

Where OpenIDX's secrets live, and how to rotate them safely — especially the
encryption master key.

## The two irreducible bootstrap secrets
A service needs these *before* it can read anything else; they can't live in the
store they unlock, so they stay in the `0600` env (`common.env` / `run-access.sh`):

- **`DATABASE_URL`** — locates the DB (where the vault + all secrets live).
- **The encryption KEK** — unlocks the encrypted-at-rest columns (see below).

Everything else *can* eventually move into the vault (roadmap: dogfood the PAM
vault for platform secrets — guac/ziti/apisix admin creds, internal token —
fetched at boot). That's a follow-up.

## Encryption-at-rest key — now rotatable (the `secretcrypt` keyring)

`secretcrypt` encrypts the sensitive columns (RS256 signing keys, TOTP/MFA
secrets, IdP client secrets, webhook secrets, per-user Guacamole passwords,
session recordings, …). It now supports a **KEK keyring** — the same
id-tagged model `internal/vault/crypto.go` already uses — so the master key
rotates **without a re-encryption flag-day**:

- `encv1:<b64>` — single-key, sealed under `ENCRYPTION_KEY` (the pre-keyring default; still read).
- `encv2:<kekID>:<b64>` — keyring, sealed under the KEK with that id.

**Single-key mode (default)** is unchanged: no `ENCRYPTION_KEYS` set → seals
`encv1`, byte-compatible with existing data. **Keyring mode is opt-in.**

### Env

| Var | Meaning |
|-----|---------|
| `ENCRYPTION_KEY` | 32-byte key. In keyring mode it's the reader for existing `encv1` values. |
| `ENCRYPTION_KEYS` | The ring: `"1:<base64-32B>,2:<base64-32B>"`. Presence switches on keyring mode. |
| `ENCRYPTION_ACTIVE_KEK_ID` | Which id new writes seal under. |

### Rotation procedure (safe, no downtime)

1. **Add** the current key to the ring and turn keyring mode on, active = current:
   - `ENCRYPTION_KEYS="1:<base64(current ENCRYPTION_KEY)>"`, `ENCRYPTION_ACTIVE_KEK_ID=1`, keep `ENCRYPTION_KEY`. Restart. (New writes become `encv2:1`; old `encv1` still read via `ENCRYPTION_KEY`.)
2. **Rotate**: add a new key and flip active:
   - `ENCRYPTION_KEYS="1:<old>,2:<new>"`, `ENCRYPTION_ACTIVE_KEK_ID=2`. Restart. New writes are `encv2:2`; everything sealed under key 1 (and `encv1`) still decrypts.
3. **Re-encrypt** (to retire the exposed key): run `cmd/rekey` so all
   `encv1` / `encv2:1` values are re-sealed under key 2 (see below).
4. **Retire**: drop key 1 from `ENCRYPTION_KEYS` (and eventually `ENCRYPTION_KEY`).
   Only safe once nothing is sealed under it — step 3 guarantees that.

Generate a key: `openssl rand -base64 32`.

## Rotating the other secrets
- **`INTERNAL_SERVICE_TOKEN`** — new value in `common.env` + `run-access.sh` (compose: `.env`; Helm: `secrets.internalServiceToken`, or delete the `-internal-token` Secret to have the next upgrade generate a new one), then restart audit-service, access-service and governance-service together. Until all three hold the same value the audit service refuses access-service's events and governance refuses its policy checks.
- **`GUACAMOLE_ADMIN_PASSWORD`** — update the guac DB admin user + env, restart access-service.
- **`APISIX_ADMIN_KEY`** — update the APISIX config + the reconciler env, restart edge + access.
- **`ZITI_ADMIN_PASSWORD`** — update the controller admin + env, restart.
- **`JWT_SECRET`** — **removed.** It was vestigial: nothing signed or verified with it, so rotating it was a no-op, while the compose file refused to start without it and this page told operators to rotate it. Tokens are RS256; rotate the real key with `POST /api/v1/admin/oauth/signing-keys/rotate`. An install that still sets the variable is told at startup that it does nothing.

### `cmd/rekey` — the re-encryption pass (step 3)

Re-seals every secretcrypt value that isn't already under the active KEK, so the
old key can be dropped from the ring. It's **correct-by-construction**: rather
than a hand-maintained column registry, it scans every text column in the public
schema for values carrying the `encv1:` / `encv2:` prefix that aren't sealed
under the active KEK, decrypts them via the ring, and re-seals under the active
KEK. Vault ciphertext (a different format) and plaintext are ignored. Idempotent;
running twice is a no-op.

```bash
# dry-run (default): report what would change, writes nothing
ENCRYPTION_KEY=... ENCRYPTION_KEYS="1:<old>,2:<new>" ENCRYPTION_ACTIVE_KEK_ID=2 \
  DATABASE_BYPASS_URL=... go run ./cmd/rekey

# apply
... go run ./cmd/rekey -dry-run=false
```

Requires keyring mode (`ENCRYPTION_KEYS` + `ENCRYPTION_ACTIVE_KEK_ID`) — it
refuses to run in single-key mode since there's no active KEK to seal under. It
also refuses a database role that does not see every organization, which includes
the services' `openidx_app`: use `DATABASE_BYPASS_URL`, or the owner if it has
`BYPASSRLS`. It skips known-large non-secret
columns (`audit_events.details`) — extend with `-skip table.col,...`.

## Status / next
- ✅ `secretcrypt` keyring — master-key rotation is now a safe config change.
- ✅ **`cmd/rekey`** — re-encryption pass; retires an exposed key (step 3).
- ⬜ **Platform secrets → vault** — move the plaintext env secrets into the vault, fetch at boot, rotate via the rotation engine.
