### Added
- **Vendor access review.** A certification campaign of type Vendor Access lists every live grant of
  external identities (applications, PAM entries, vault secrets, groups, roles, network services,
  devices and closed-list targets). Each identity's sponsor decides, quarterly by default, and a
  revoke ends the grant and the sessions that rest on it. An administrator turns it on in
  Governance, Certification Campaigns.
  - A target removed from someone inside a running engagement stays removed for that engagement.
    A new engagement grants it again.
  - A closed-list target that is revoked also leaves the vendor's open engagements.
  - Group mapping at sign-in no longer puts an external user back in a group an access review
    removed them from. An administrator can still add them by hand.
  - A revoked item is final, and a closed vendor access review takes no more decisions.
