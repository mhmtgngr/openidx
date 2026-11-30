### Fixed
- **The agent-rollout operator no longer retires pending access plans.** Its
  sync marked every pending proposal of the organization that was not its own
  step as superseded, so an access plan waiting for an administrator was
  dropped the next time the rollout operator ran; its list, approve and reject
  also accepted any kind of proposal. They now look only at rollout steps.
