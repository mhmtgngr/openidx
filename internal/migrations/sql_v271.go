package migrations

// Migration 271: cards an outside AI client prepares for a person to confirm.
//
// An MCP client may prepare a card (connect, ask for access, ask IT for an
// application); the person confirms it on OpenIDX's own page, signed in. The
// card keeps what the confirm page shows beside the place: the person's own
// words for a request (payload) and the client that prepared it
// (acting_client). A person who cancels it leaves it 'declined', so the
// client is told no rather than "not yet".

var mcpConfirmUp = `-- Migration 271: cards prepared by an outside client.
ALTER TABLE agentic_intents ADD COLUMN IF NOT EXISTS payload JSONB NOT NULL DEFAULT '{}';
ALTER TABLE agentic_intents ADD COLUMN IF NOT EXISTS acting_client TEXT;
ALTER TABLE agentic_intents DROP CONSTRAINT IF EXISTS agentic_intents_status_check;
ALTER TABLE agentic_intents ADD CONSTRAINT agentic_intents_status_check
    CHECK (status IN ('offered','used','expired','declined'));
`

var mcpConfirmDown = `-- Rollback migration 271.
UPDATE agentic_intents SET status = 'expired' WHERE status = 'declined';
ALTER TABLE agentic_intents DROP CONSTRAINT IF EXISTS agentic_intents_status_check;
ALTER TABLE agentic_intents ADD CONSTRAINT agentic_intents_status_check
    CHECK (status IN ('offered','used','expired'));
ALTER TABLE agentic_intents DROP COLUMN IF EXISTS acting_client;
ALTER TABLE agentic_intents DROP COLUMN IF EXISTS payload;
`
