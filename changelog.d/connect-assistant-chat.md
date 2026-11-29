### Added
- **The assistant chat can take a person where they want to go.** `POST
  /api/v1/access/my/assist/messages` takes `"mode": "connect"`: the model may
  search the person's own map (`find_my_destinations`), walk the diagnosis
  ladder for a place or a folder (`explain_my_access`), read what they hold
  (`my_entitlements`) and ask for a connect or access-request card
  (`offer_connect`, `offer_access_request`). The server makes each card as `POST
  /my/assist/cards` does, records the conversation on it, and returns it in the
  answer's `cards` (always a list) when `ASSIST_CONNECT=on`; under `observe` the
  card is recorded and not shown, under `off` nothing is recorded. A card can
  only be asked for a place this conversation's own search returned, and the
  model is never shown a card's id. The device chat keeps its two device tools;
  the operations chat does not get the connect tools.

### Fixed
- **Tool calls no longer count as questions against the assistant's limit.**
  The per-person limit (20 questions in 10 minutes) counted every tool result
  as a question, so a few answers that used tools could reach it; it now counts
  one per question asked.
