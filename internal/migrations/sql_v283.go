package migrations

// Migration 283: the vendor access review (#975).
//
// review_items gains reviewer_id, the one person who may decide an item beside
// the review's own reviewer and an administrator: a vendor identity's sponsor.
//
// vendor_access_exclusions records that a review removed one target from one
// person inside one engagement. The engagement still covers the target for its
// other members, so without the record its sync would write the grant again.
const (
	vendorAccessReviewUp = `-- Migration 283: vendor access review
ALTER TABLE review_items ADD COLUMN IF NOT EXISTS reviewer_id UUID;
CREATE INDEX IF NOT EXISTS idx_review_items_reviewer ON review_items (org_id, reviewer_id) WHERE reviewer_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS vendor_access_exclusions (
    engagement_id UUID NOT NULL REFERENCES vendor_engagements(id) ON DELETE CASCADE,
    org_id        UUID NOT NULL,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_type   VARCHAR(32) NOT NULL,
    target_id     TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, user_id, target_type, target_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_access_exclusions TO openidx_app;
DROP POLICY IF EXISTS pol_vendor_access_exclusions_org_scope ON vendor_access_exclusions;
CREATE POLICY pol_vendor_access_exclusions_org_scope ON vendor_access_exclusions
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE vendor_access_exclusions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vendor_access_exclusions FORCE  ROW LEVEL SECURITY;
`

	// Down forgets the removals: a running engagement grants again what a
	// review had removed.
	vendorAccessReviewDown = `DROP TABLE IF EXISTS vendor_access_exclusions;
DROP INDEX IF EXISTS idx_review_items_reviewer;
ALTER TABLE review_items DROP COLUMN IF EXISTS reviewer_id;
`
)
