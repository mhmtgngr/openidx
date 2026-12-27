### Added

- The kill switch can quarantine the user's devices without disabling the
  account (`quarantine_devices`). The devices lose their network access, and
  enrolling them again answers 403 `agent_quarantined`. An administrator lifts
  the quarantine on the Agent Fleet page, or with
  `POST /api/v1/access/agents/{agent_id}/reinstate`. Migration 279 adds the
  column this needs.
