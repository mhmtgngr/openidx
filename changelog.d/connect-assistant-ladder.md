### Added
- **"Why can't I reach this?" is answered in a fixed order.** The rule engine
  now places every cause on one of seven rungs (network, agent, tunnel, device
  trust, person, entitlement, the server's side) and reports the ladder: the
  first rung that fails, the rungs above it that were not yet the question, and
  the ones nobody could see. `POST /api/v1/access/my/diagnose/target` walks it
  for one place on the signed-in person's map, or for a whole folder, judging
  the device once and each place separately; when the device itself cannot get
  there, the folder's places are not listed at all. Four things the server can
  know about a privileged entry are new causes: each session waits for an
  approval (`APPROVAL_REQUIRED`) or a moderator (`MODERATOR_REQUIRED`), the
  target does not take the connection (`TARGET_PORT_CLOSED`), and the entry has
  no account to sign in with (`CREDENTIAL_MISSING`). The target check is one
  TCP connect with a two second limit, remembered for five minutes and limited
  to twenty fresh checks per person in ten minutes. `POST /my/diagnose` answers
  as before, with the ladder added.
