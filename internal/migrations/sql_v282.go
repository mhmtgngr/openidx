package migrations

// Migration 282: unified_audit_events joins the hash chain and the SIEM feed,
// audit_events gets the same delivery mark, and each chain a recorded head.
//
// Device and agent events, proxy and overlay access decisions and the kill
// switch are written to unified_audit_events, which v181 left out of the chain
// and the SIEM forwarder never read. The rows get the same three chain columns
// as audit_events, filled by the same sealer into a second sequence per
// organization, so no writer changes and none waits for a lock.
//
// siem_forwarded_at marks delivery per row, on both tables. A (time, id) cursor
// like the one v175 made for audit_events loses a row that commits after the
// cursor passed its time; the Ziti and Guacamole imports write rows dated
// minutes or hours back. The audit_events rows up to the cursor count as sent:
// the column arrives with a default, which marks them without rewriting the
// table, and the rows past the cursor are cleared. Where nothing was ever sent
// no row is marked.
//
// audit_chain_heads holds how far each chain has been sealed, signed. The
// trigger lets a head only move forward, for any role that cannot drop it. A
// deletion is let through once the organization is gone, for the cascade.
//
// The foreign keys to users and proxy_routes go. They were ON DELETE SET NULL,
// so deleting a user or a route rewrote the events that name it, which breaks
// the seal and takes the actor out of the evidence. audit_events never had
// them. The key to organizations stays: an organization's trail goes with it.
//
// Rows already there are sealed and forwarded by the same sweeps, oldest first.
// Down drops the columns, and with them the chain and the delivery marks.

var unifiedAuditChainUp = `-- Migration 282: hash chain for unified_audit_events, SIEM delivery marks, chain heads.
ALTER TABLE unified_audit_events ADD COLUMN IF NOT EXISTS chain_seq BIGINT;
ALTER TABLE unified_audit_events ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE unified_audit_events ADD COLUMN IF NOT EXISTS event_hash TEXT;
ALTER TABLE unified_audit_events ADD COLUMN IF NOT EXISTS siem_forwarded_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_unified_audit_chain
    ON unified_audit_events (org_id, chain_seq) WHERE chain_seq IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_unified_audit_unsealed
    ON unified_audit_events (org_id, created_at, id) WHERE event_hash IS NULL;
CREATE INDEX IF NOT EXISTS idx_unified_audit_unforwarded
    ON unified_audit_events (created_at, id) WHERE siem_forwarded_at IS NULL;

DO
$$
DECLARE
    sent siem_forward_cursor%ROWTYPE;
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                  AND table_name = 'audit_events' AND column_name = 'siem_forwarded_at') THEN
        RETURN;
    END IF;
    -- Taken before the cursor is read: a forwarder mid-batch has read the table.
    LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE;
    SELECT * INTO sent FROM siem_forward_cursor WHERE id = 1;
    IF sent.last_id IS NULL THEN
        ALTER TABLE audit_events ADD COLUMN siem_forwarded_at TIMESTAMPTZ;
    ELSE
        ALTER TABLE audit_events ADD COLUMN siem_forwarded_at TIMESTAMPTZ DEFAULT NOW();
        ALTER TABLE audit_events ALTER COLUMN siem_forwarded_at DROP DEFAULT;
        -- An owner without BYPASSRLS would match no row here, and nothing would say so.
        CREATE POLICY pol_audit_events_v282 ON audit_events USING (true);
        UPDATE audit_events SET siem_forwarded_at = NULL WHERE (timestamp, id) > (sent.last_ts, sent.last_id);
        DROP POLICY pol_audit_events_v282 ON audit_events;
    END IF;
END
$$;
CREATE INDEX IF NOT EXISTS idx_audit_events_unforwarded
    ON audit_events (timestamp, id) WHERE siem_forwarded_at IS NULL;

CREATE TABLE IF NOT EXISTS audit_chain_heads (
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    trail         TEXT NOT NULL CHECK (trail IN ('audit_events', 'unified_audit_events')),
    chain_seq     BIGINT NOT NULL CHECK (chain_seq > 0),
    event_hash    TEXT NOT NULL,
    sealed_at     TIMESTAMPTZ NOT NULL,
    signature     TEXT NOT NULL,
    siem_seq      BIGINT NOT NULL DEFAULT 0,
    siem_sent_at  TIMESTAMPTZ,
    PRIMARY KEY (org_id, trail)
);
DROP POLICY IF EXISTS pol_audit_chain_heads_org_scope ON audit_chain_heads;
CREATE POLICY pol_audit_chain_heads_org_scope ON audit_chain_heads
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE audit_chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain_heads FORCE  ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON audit_chain_heads TO openidx_app;

CREATE OR REPLACE FUNCTION audit_chain_head_only_advances() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM public.organizations WHERE id = OLD.org_id) THEN
            RAISE EXCEPTION 'an audit chain head cannot be deleted';
        END IF;
        RETURN OLD;
    END IF;
    IF (NEW.org_id, NEW.trail) IS DISTINCT FROM (OLD.org_id, OLD.trail)
       OR NEW.chain_seq < OLD.chain_seq
       OR (NEW.chain_seq = OLD.chain_seq AND (NEW.event_hash, NEW.sealed_at, NEW.signature)
           IS DISTINCT FROM (OLD.event_hash, OLD.sealed_at, OLD.signature)) THEN
        RAISE EXCEPTION 'an audit chain head only moves forward';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_audit_chain_head_only_advances ON audit_chain_heads;
CREATE TRIGGER trg_audit_chain_head_only_advances BEFORE UPDATE OR DELETE ON audit_chain_heads
    FOR EACH ROW EXECUTE FUNCTION audit_chain_head_only_advances();

-- Last: this locks users and proxy_routes too, and the index builds take time.
ALTER TABLE unified_audit_events DROP CONSTRAINT IF EXISTS unified_audit_events_user_id_fkey;
ALTER TABLE unified_audit_events DROP CONSTRAINT IF EXISTS unified_audit_events_route_id_fkey;

GRANT UPDATE ON unified_audit_events TO openidx_app;
`

var unifiedAuditChainDown = `-- Rollback migration 282.
DROP TABLE IF EXISTS audit_chain_heads;
DROP FUNCTION IF EXISTS audit_chain_head_only_advances();
DROP INDEX IF EXISTS idx_audit_events_unforwarded;
ALTER TABLE audit_events DROP COLUMN IF EXISTS siem_forwarded_at;

DROP INDEX IF EXISTS idx_unified_audit_unforwarded;
DROP INDEX IF EXISTS idx_unified_audit_unsealed;
DROP INDEX IF EXISTS idx_unified_audit_chain;
ALTER TABLE unified_audit_events DROP COLUMN IF EXISTS siem_forwarded_at;
ALTER TABLE unified_audit_events DROP COLUMN IF EXISTS event_hash;
ALTER TABLE unified_audit_events DROP COLUMN IF EXISTS prev_hash;
ALTER TABLE unified_audit_events DROP COLUMN IF EXISTS chain_seq;

UPDATE unified_audit_events e SET user_id = NULL
 WHERE user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = e.user_id);
UPDATE unified_audit_events e SET route_id = NULL
 WHERE route_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM proxy_routes r WHERE r.id = e.route_id);
ALTER TABLE unified_audit_events
    ADD CONSTRAINT unified_audit_events_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE unified_audit_events
    ADD CONSTRAINT unified_audit_events_route_id_fkey FOREIGN KEY (route_id) REFERENCES proxy_routes(id) ON DELETE SET NULL;
`
