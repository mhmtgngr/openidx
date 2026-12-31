### Changed

- **An organization's last administrator can no longer be removed by an administrative change.** Taking the role away, replacing a user's roles, disabling, deleting or offboarding the account, deleting or renaming the `admin` role, bulk operations, lifecycle rules and policies, the stale-account actions and an access review's revocation are refused while nobody else who can sign in is an administrator. The answer is 409, or, where accounts are handled in a run, an error on that account. Two such changes at the same moment cannot both go through.
- **A decision in an access review that is rolled back no longer cuts anyone's live network connections.**
- **Deleting a role is one step.** A delete that fails leaves every holder's assignment in place.

### Security

- **The console uses js-yaml 4.3.3,** which fixes CVE-2026-162278.

### Upgrade notes

- **To replace an organization's only administrator, make the new person an administrator first.**
- **The check does not cover** the kill switch, automatic risk responses, a breach incident's full quarantine, account signals from an identity provider, directory, HR and SCIM synchronization, role assignments that end on their own date, and data-subject erasure or restriction. These can still leave an organization without an administrator: keep at least two.
