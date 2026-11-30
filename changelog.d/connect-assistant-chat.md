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
  model is never shown a card's id, and one question can ask for at most three
  cards. The device chat keeps its two device tools;
  the operations chat does not get the connect tools.

### Fixed
- **Tool calls no longer count as questions against the assistant's limit.**
  The per-person limit (20 questions in 10 minutes) counted every tool result
  as a question, so a few answers that used tools could reach it; it now counts
  one per question asked.
- **A conversation is full after 20 questions, not after 40 stored turns.**
  Tool calls and their results were counted too, so a conversation that used
  tools ended after a few questions with "no such conversation"; a full one now
  answers 409 "start a new one".
- **The ladder no longer calls the device optional for an internal link.** A
  link or website entry whose address only resolves inside the network (a
  private address, a name with no dot, or a suffix such as `.local`, `.lan`,
  `.internal`, `.corp`) needs the tunnel, so the device's rungs stop the ladder
  for it like they do for a dark application.
