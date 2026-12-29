### Changed
- **A SAML logout from one service provider now reaches the others.** After a
  signed LogoutRequest, the person's other service providers that have a Single
  Logout URL are sent a LogoutRequest too.

### Fixed
- A SAML LogoutRequest whose Issuer or ID is over long or not plain text is
  refused before it is logged or audited, and one whose RelayState is over long
  (2048 bytes) is refused.
