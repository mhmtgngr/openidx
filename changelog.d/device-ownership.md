### Security

- **A person can no longer take over an enrolled device by naming its
  fingerprint.** Enrolling a device that nobody owns now needs the request to
  be signed with the key that device already holds. Without that the answer is
  409 `agent_ownership_unproven`, and the device is left as it was. Agents sign
  their enrolment from this release on.
- `POST /api/v1/access/enroll` takes a session only when its token carries the
  `agent.enroll` scope, and the ticket it returns is good for 15 minutes
  instead of 7 days. Refusals are audited as `access.enroll_denied`.
- Revoking a device from the fleet page reports what could not be done. An
  overlay identity that could not be deleted stays on the device, so revoking
  again removes it.

### Upgrade notes

- To claim a device that was enrolled with a fleet token, sign in from the
  agent's tray, or have an administrator assign the device. Enrolling it again
  from a code works only with an agent of this release or later.
- An application that calls `POST /api/v1/access/enroll` with a user's token
  has to request the `agent.enroll` scope.
