# Connect assistant 6d — assistant tools and chat cards

**Spec:** `docs/plans/2026-11-28-baglan-asistani-design.md` (slice 6d).
Builds on 6a (map, resolver), 6b (ladder), 6c (intents, `ASSIST_CONNECT`).

**Goal:** a person can say in the assistant chat where they want to go; the
model finds the place on their own map, explains the ladder, and asks the
server for a card. The server mints the card exactly as `POST /my/assist/cards`
does and returns it in the chat answer's `cards[]`.

## Decisions

- Tools are thin wrappers over the same functions the endpoints use. The three
  handlers are split into `myDestinations`, `myEntitlements`, `diagnoseTarget`
  (each returns the body or a typed error) so a tool and a page cannot differ.
- A tool needs the authenticated request (roles, audit). `assistTurn` puts a
  per-turn state in the context (`withAssistTurn`): the request, the
  conversation id, the effective `ASSIST_CONNECT`, the targets this
  conversation has been shown, and the cards minted this turn. Only
  `assistTurn` makes one; a tool called without it refuses.
- **Only a target returned to this conversation:** `offer_connect` and
  `offer_access_request` accept a target only if `find_my_destinations`
  returned it in this turn or an earlier turn of the same conversation (read
  back from the stored, server-side history: tool results fenced as
  `find_my_destinations`). The map check in `offerCard` still runs after it.
- Cards minted in chat carry the conversation id (`agentic_intents.session_id`).
- `ASSIST_CONNECT`: off → the offer tools answer `not_available` and record
  nothing; observe → the card is recorded, not returned, and the model is told
  it is not shown; on → returned in `cards[]`. Kill switch and effective mode
  off already stop the whole chat. Each offer spends the person's card budget.
- Chat mode: `POST /my/assist/messages` takes `"mode":"connect"`; it uses the
  connect system prompt. The device verdict is still computed and returned.
  `cards` is always present in the answer (empty when none).
- Tools (all `AudienceUser`): `find_my_destinations` (read),
  `explain_my_access` (read), `my_entitlements` (read), `offer_connect`
  (propose), `offer_access_request` (propose).

**Ruling:** `offer_fix` is not in 6d. There is no endpoint a person can call
to restart their own tunnel; the safe fixes run only from the device's own
report (`runAutoFixes`). A fix card needs that endpoint and the `fix` intent
wiring, and belongs with `recheck_posture` in 6f. Cost if wrong: the chat
cannot offer "restart the tunnel" until 6f; it can still say it.

## Tasks

1. Split the three handlers into functions; handlers unchanged in behaviour
   (existing endpoint tests stay green).
2. Turn state + the five tools + the session-shown rule, tested through the
   registry with a scripted provider (`providerOverride`).
3. Connect mode on `/my/assist/messages`, `cards[]`, OpenAPI, changelog.

## Tests (names)

- `TestConnectToolsFindAndOffer` — scripted model calls find then offer_connect;
  answer carries one card with the DB name, `session_id` set on the intent.
- `TestConnectToolsRefuseUnseenTarget` — offer for a visible place never
  returned by find in this conversation → refused, nothing recorded.
- `TestConnectToolsSeenInEarlierTurn` — find in turn 1, offer in turn 2 works.
- `TestConnectToolsHiddenPlaceLikeMissing` — find for a hidden entry answers
  the same as for a missing one.
- `TestConnectToolsObserveRecordsNoCard`, `TestConnectToolsOffRecordsNothing`.
- `TestConnectToolsExplain` — explain_my_access returns the ladder of a target.
- `TestConnectToolsInjectedName` — an entry named like an instruction is only
  data: the card's name is the DB name, description never in tool output.

## Review focus

- A tool run outside `assistTurn` (no turn state) must refuse, not panic.
- The shown-targets read must not accept an id that only appears inside some
  other tool's output.
- Observe must not leak a card's intent id to the model or the page.
- Budget: a model looping on offers stops at the card budget.
- History truncation (20 turns): a target shown earlier than the loaded window
  is "not shown"; acceptable, the model can search again.
