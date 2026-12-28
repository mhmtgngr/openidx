### Security
- **A SAML application's ACS and logout addresses must be http or https.** The
  browser is sent to both from the sign-in page.
- **A client that fails to authenticate is in the audit trail**, as
  `client_authentication`: at the token, device, introspection and revocation
  endpoints.
- **Tokens in invitations, address verification and agent sign-in are longer**
  (130 random bits). Ones already sent keep working.
- **SCIM answers are not cached**, the default content security policy names
  `object-src` and `base-uri`, and the application hosts offer the console's
  TLS ciphers only.

### Fixed
- **An audit archive is restored whole or not at all.** Events that could not
  be stored were skipped and the restore reported success.
- **The evidence download's file name is complete** when the framework's name
  has a space.
- **A sign-out that could not end a session is logged as an error**, as is a
  country restriction that could not be read.
