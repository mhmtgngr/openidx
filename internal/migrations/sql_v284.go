package migrations

// Migration 284: the record of an external (vendor) user's web sessions.
//
// A vendor's privileged sessions are recorded and their sponsor can end them.
// Their web sessions through the identity-aware proxy left only the proxy
// session row, which does not say what was asked for.
//
// vendor_web_sessions is one row per sign-in (the login session the proxy
// sessions of every application host were signed in from), and
// vendor_web_requests the requests the proxy carried for it: time, method,
// path without query, status, application and client address. Nothing of a
// request's body, headers, cookies or tokens has a column here. request_count
// numbers a session's requests, so that the newest are kept.
//
// proxy_sessions.login_session_id is the login session a proxy session was
// signed in from; NULL where the token carried none, and on sessions signed in
// before this.

var vendorWebJournalUp = `-- Migration 284: vendor web session journal.
ALTER TABLE proxy_sessions ADD COLUMN IF NOT EXISTS login_session_id VARCHAR(64);

CREATE TABLE IF NOT EXISTS vendor_web_sessions (
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    session_key         VARCHAR(64) NOT NULL,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_request_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    request_count       BIGINT NOT NULL DEFAULT 0,
    sponsor_notified_at TIMESTAMPTZ,
    PRIMARY KEY (org_id, session_key)
);

CREATE TABLE IF NOT EXISTS vendor_web_requests (
    org_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    session_key  VARCHAR(64) NOT NULL,
    seq          BIGINT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    method       VARCHAR(32) NOT NULL,
    path         VARCHAR(2048) NOT NULL,
    status       INTEGER,
    route_id     UUID,
    application  VARCHAR(255) NOT NULL,
    client_ip    VARCHAR(64) NOT NULL,
    PRIMARY KEY (org_id, session_key, seq),
    FOREIGN KEY (org_id, session_key) REFERENCES vendor_web_sessions(org_id, session_key) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_vendor_web_requests_age ON vendor_web_requests (requested_at);

DROP POLICY IF EXISTS pol_vendor_web_sessions_org_scope ON vendor_web_sessions;
CREATE POLICY pol_vendor_web_sessions_org_scope ON vendor_web_sessions
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE vendor_web_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vendor_web_sessions FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pol_vendor_web_requests_org_scope ON vendor_web_requests;
CREATE POLICY pol_vendor_web_requests_org_scope ON vendor_web_requests
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE vendor_web_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE vendor_web_requests FORCE  ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_web_sessions TO openidx_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_web_requests TO openidx_app;
`

var vendorWebJournalDown = `-- Rollback migration 284.
DROP TABLE IF EXISTS vendor_web_requests;
DROP TABLE IF EXISTS vendor_web_sessions;
ALTER TABLE proxy_sessions DROP COLUMN IF EXISTS login_session_id;
`
