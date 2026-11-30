package migrations

// Migration 268: application requests.
//
// When a person asks the connect assistant for something their map does not
// have, they can ask IT for it. The request is an agentic_proposals row of a
// new kind, 'app_request': the operator sees it in a queue and resolves or
// rejects it. Its target_id is the request's normalized name, so the existing
// "one pending per kind and target" index merges a second person's request
// for the same name into the first one instead of opening another.
//
// The assistant's card for it is an agentic_intents row of the same kind.

var appRequestsUp = `-- Migration 268: application requests.
ALTER TABLE agentic_proposals DROP CONSTRAINT IF EXISTS agentic_proposals_kind_check;
ALTER TABLE agentic_proposals ADD CONSTRAINT agentic_proposals_kind_check
    CHECK (kind IN ('rollout_pause', 'rollout_advance', 'access_open', 'app_request'));
ALTER TABLE agentic_intents DROP CONSTRAINT IF EXISTS agentic_intents_kind_check;
ALTER TABLE agentic_intents ADD CONSTRAINT agentic_intents_kind_check
    CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device','app_request'));
`

var appRequestsDown = `-- Rollback migration 268.
DELETE FROM agentic_proposals WHERE kind = 'app_request';
DELETE FROM agentic_intents WHERE kind = 'app_request';
ALTER TABLE agentic_intents DROP CONSTRAINT IF EXISTS agentic_intents_kind_check;
ALTER TABLE agentic_intents ADD CONSTRAINT agentic_intents_kind_check
    CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device'));
ALTER TABLE agentic_proposals DROP CONSTRAINT IF EXISTS agentic_proposals_kind_check;
ALTER TABLE agentic_proposals ADD CONSTRAINT agentic_proposals_kind_check
    CHECK (kind IN ('rollout_pause', 'rollout_advance', 'access_open'));
`
