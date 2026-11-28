### Added
- **The connect assistant can hand a person a card for a place.** `POST
  /api/v1/access/my/assist/cards` mints a card for one place on the signed-in
  person's own map: a connect card for a place that is ready, or a request card
  for a privileged entry whose sessions wait for an approval. The card's name,
  kind and folder come from the map, it lives five minutes and it is used once
  (migration 267, `agentic_intents`). Its click sends it back in the
  `X-Assist-Intent` header to `POST /pam/entries/:id/connect` or `/request`,
  which apply every gate they always did: a card that is not the caller's own,
  offered and unexpired card for that entry is refused with 409 before any gate
  runs, a successful launch or request spends it, and a launch records it on
  its session (`pam_entry_sessions.assist_intent_id`). Offers, uses and expired
  cards are audited (`assist.intent.offered|used|expired`). `ASSIST_CONNECT`
  decides whether cards are shown, and the organization's assistant kill switch or
  `AGENTIC_MODE=off` turns them off too: `off`, `observe` (the default: offers are
  recorded, no card is shown) or `on`; any other value stops the service.
  Offered cards are deleted 30 days after they expire; the audit log stays.
  `applications.aliases` is added for the assistant's search.
