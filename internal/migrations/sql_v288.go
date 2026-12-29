package migrations

// Migration 288: certification campaign deadlines start being processed.
//
// Until now no deadline of a campaign run was acted on, so an installation can
// hold runs that are long overdue. campaign_runs.unenforced_before records, on
// the rows that exist now, when processing began: a run whose deadline is
// earlier is closed without revoking anything. A column default applies it, so
// no UPDATE under row-level security is involved; new rows have no value.
const (
	campaignDeadlineCutoverUp = `-- Migration 288: campaign deadline cut-over
ALTER TABLE campaign_runs ADD COLUMN IF NOT EXISTS unenforced_before TIMESTAMPTZ DEFAULT NOW();
ALTER TABLE campaign_runs ALTER COLUMN unenforced_before DROP DEFAULT;
`

	campaignDeadlineCutoverDown = `ALTER TABLE campaign_runs DROP COLUMN IF EXISTS unenforced_before;
`
)
