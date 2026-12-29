# internal/audit

The audit service: event search and export, the live event stream, and the
tamper-evident trail. The reference is `docs/docs/reference/audit.md`.

The trail is two HMAC-SHA256 hash chains per tenant, one over `audit_events` and
one over `unified_audit_events` (device, proxy and overlay events):

- `logger.go` computes an event's hash over its content and the hash before it,
  keyed with `AUDIT_CHAIN_SECRET`.
- `chain.go` holds `ChainSealer`. A sweep seals new events into the chain, and
  `GET /api/v1/audit/chain/verify` walks both and names the first break. An event
  is tamper-evident once it is sealed; the answer includes how many are not yet.
