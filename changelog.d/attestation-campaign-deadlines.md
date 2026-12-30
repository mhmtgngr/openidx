### Fixed

- Launching an attestation campaign is all or nothing: when an item cannot be created the launch fails and the campaign stays a draft, instead of reporting success over a partial review. A vault grant to a group or a role is now listed for review, and revoking it removes the grant.
- An attestation item records who decided it and when, and **Attestation Campaigns** shows both.
- An attestation campaign's due date, auto-revoke, reminder days and escalation days now take effect (the governance service, hourly). At the due date the campaign closes; undecided items are recorded as not decided, or revoked with auto-revoke, with the access removed and tokens cut. **Attestation Campaigns** has fields for the due date and reminder days. Auto-revoke without a due date and a launch after the due date are refused. A campaign already overdue at the upgrade is closed with nothing revoked.
- A certification campaign whose named reviewer can no longer review gives the run to an administrator, and says so in the notification and in the run history. A vendor access campaign did not replace such a reviewer.
