### Fixed

- A reviewer's revocation on an attestation campaign can no longer remove the organization's last administrator role: the answer is 409 and the item stays undecided.
- A decision and a delegation on an attestation item are written to the audit log with who did it, to whose access and the reason.
- Nobody reviews their own access on an attestation campaign: such an item goes to another administrator or stays without a reviewer, which the launch says, and a decision by its subject is refused unless they are the only administrator.
- An attestation campaign's `scope` was stored and ignored. A scope other than `{}` is now refused (400); a draft that stored one launches after it is cleared.
