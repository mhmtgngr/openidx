# Connect assistant 7b — outside clients prepare, the person confirms in OpenIDX

Spec: `docs/plans/2026-11-28-baglan-asistani-design.md` (Aşama 2, slice 7b).
Protocol: MCP 2026-07-28 (stateless; `input_required` results; URL-mode
elicitation; prompts; completion). The `-32042` error of 2025-11-25 is not
used: this revision forbids it.

## What it does

An outside AI client holding a token with the new scope `assist:prepare` may
call three more tools on `/api/v1/access/mcp`:

| Tool | Prepares | The person confirms with |
|---|---|---|
| `offer_connect {target}` | a connect card for a ready place on their map | the endpoint a click uses (`/pam/entries/:id/connect`, or the place's address) |
| `offer_access_request {target, reason?}` | an access-request card | `/pam/entries/:id/request` |
| `offer_app_request {name, url?, reason?}` | a request to IT | `/my/app-requests` |

Nothing opens or is sent from MCP. The tool records the card (an
`agentic_intents` row, 10 minutes, the acting client and the person's words on
it) and answers `resultType: "input_required"` with one URL-mode
`elicitation/create` whose URL is OpenIDX's confirm page
`/assist/confirm/<intent id>`. `requestState` is the intent id: on the retry it
is only a pointer, looked up with the token's own organization, person and
client, so a forged state finds nothing.

On the retry the tool answers from the card: used → done; declined/expired →
not done; still offered → not confirmed yet. A client that did not declare
`elicitation.url` gets the confirm link as text instead.

The confirm page is the person's own signed-in console session (the spec's
"the user who opens the URL is the user who started it": the card is read by
`user_id` of the session; another person gets 404). It shows the client's name
and the card (name, kind, folder from the map, never from the client), and two
buttons: confirm (runs the card exactly as 6e does, with `X-Assist-Intent`) and
cancel (`POST /my/assist/intents/:id/decline`). A web-address card is spent by
`POST /my/assist/intents/:id/open`, which returns the address.

Prompts (`prompts/list`, `prompts/get`): `connect`, `why-cant-i-connect`,
`request-access`, `request-app`, `my-access` — fixed text; arguments are
quoted as the person's words. Completion (`completion/complete`) completes a
prompt's `target` from the names on the person's own map (at most 100).

## Stops

- `assist:prepare` absent → the offer tools are not listed and refused.
- ASSIST_CONNECT off, the kill switch or mode off → not available, nothing recorded; observe → recorded, not offered.
- The card budget (30 / 10 min per person) and 3 offers per call apply.
- A card for a place not on the person's map is the same "no card" as one that does not exist.

## Migration 271

`agentic_intents`: `payload JSONB NOT NULL DEFAULT '{}'` (the person's words for
an application or access request), `acting_client TEXT` (the client a card was
prepared by), status gains `declined`.

## Tests (test first)

- mcpserver: capabilities parsed from `_meta`; `input_required` shape and the retry's `inputResponses`/`requestState` reach Call; prompts/list, prompts/get (unknown name / missing argument → -32602); completion/complete (≤100 values); discover lists prompts and completions.
- access: offer without the scope refused; with it → input_required with the confirm URL; no URL capability → text link; retry before confirm → not yet; after the connect endpoint ran with the header → done; decline → declined; another person's / another client's state → no such card; not on map → no card; off/observe; confirm page read by another person → 404; open spends a web card once.
- console: confirm page renders the card and client, confirm runs the action with the header, cancel declines, expired shows the message.

## Review focus

1. A client replays another person's intent id as requestState.
2. A client names a place the person cannot see.
3. The confirm link opened by a different signed-in person.
4. A prompt argument carrying instructions.
5. Confirm pressed twice / after expiry.
