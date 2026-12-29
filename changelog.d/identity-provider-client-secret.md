### Fixed
- **The client secret typed for an identity provider is saved.** Creating or
  editing a provider dropped the secret, and an edit removed the stored one. A
  secret is now stored encrypted, kept when an edit does not change it, and
  never returned. Changing the issuer or discovery URL asks for it again. Enter
  the secret again for providers saved without it.
