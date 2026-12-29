### Added

- My Devices: a signed-in user can revoke their own enrolled device. It ends the device's network access, sign-ins and trust as an administrator's revoke does.
- Agent Fleet: **Reinstate** for a revoked device. It needs a fresh second factor, leaves the device untrusted until it enrols again, and asks for the device key it had. A device that lost its key is retired and enrolled as a new one.
- Agent Fleet enrollment tokens: a description, a one-day lifetime, and single-use tokens are listed while they can still be used.

### Changed

- Device trust: **Auto-approve Corporate Devices** no longer looks at the device's name, which its user can set. Only the device type `corporate`, written by MDM or admin tooling, counts.
- Lifting a quarantine needs a fresh second factor even with `STEPUP_GATE=off`.

### Fixed

- A device trust request past its expiry, or for a device whose access was ended, can no longer be approved.
- Retiring a device while the network controller is away keeps its network identity on record and removes it once the controller is back. Until then the device cannot be purged.

- **Request Trust** on My Devices now files a request that administrators see and decide under Device Trust Approval. Before, it was accepted and dropped.
- Device Trust Approval lists requests from users who have no first or last name, and requests filed by the access proxy.
- The "device trust" notifications link to the approval page and to My Devices.
