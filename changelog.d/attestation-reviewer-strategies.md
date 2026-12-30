### Fixed

- Attestation campaigns now act on the **Specific User** and **Resource Owner** reviewer strategies; both assigned every item to the account named `admin`. **Specific User** asks who, and a reviewer who cannot review is refused (400), also at launch. A campaign drafted with **Specific User** before this change names nobody and has to be created again.
- Items with no reviewer of their own go to a holder of the administrator role, not to the account that happens to be called `admin`.
- The reviewer of an attestation item is told, and lists and decides their own items on **Attestation Campaigns** without being an administrator. A disabled or external manager, or the subject themself, is not made the reviewer; an item is not delegated to an external user.
- The campaign page lists undecided attestation items; it left them out.
- Revoking an item of an **Entitlement Review** removes the role. It recorded the revocation and left the role in place.
