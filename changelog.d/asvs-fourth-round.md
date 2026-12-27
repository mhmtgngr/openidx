### Security

- **New passwords are judged by length and by what attackers try first.** A new
  password needs the minimum length set in Settings, Security (12 by default,
  never below 8), and is refused when it is among the most common ones, is based
  on the person's name or address, or has appeared in a known data breach.
  Rules about kinds of characters, expiry and history are gone from the console;
  the last two were never applied. The console's minimum length was not applied
  either: every service used 8.
- **Signing out asks first when another site may have sent the browser.** A
  sign-out request with neither a bearer token nor an ID token of the signed-in
  person now shows a page with a button. Nothing ends until it is pressed.
- **SAML messages signed with SHA-1 are refused**, in the XML and in the
  redirect binding.

### Changed

- An application that uses a grant type it is not registered for is named in the
  oauth-service log, once per process. A later release will refuse the request.

### Fixed

- **Edited email templates are sent.** The Email Templates page saved changes
  that no mail used. The invitation, sign-in link, password reset, address
  verification and welcome mails now use the organization's text. A template
  that cannot be filled in, or lacks its link, is refused when it is saved, and
  the built-in mail is sent if one is already stored.
- "Reset to default" works for every template and restores the original texts.
- Subjects with letters outside ASCII are encoded, and a mail with a text body
  carries both forms.

### Documentation

- Five security references: cryptography, logging inventory, data
  classification, authorization rules, and authentication and limits.

### Upgrade notes

- Existing passwords keep working. A new password now needs 12 characters unless
  Settings, Security says otherwise.
- identity-service and oauth-service call `api.pwnedpasswords.com` when a
  password is set. On a network with no way out, set
  `PASSWORD_BREACH_CHECK=false`; otherwise each change waits up to 3 seconds and
  is then accepted.
- A SAML partner that signs with SHA-1 is refused until it moves to RSA-SHA256.
  Set `SAML_ALLOW_SHA1=true` to keep accepting it meanwhile.
- An application that ends sessions with a plain link to `/oauth/logout` should
  send `id_token_hint`. Without it the person sees one more page.
- **Look at the Email Templates page before upgrading.** Edits saved there had
  no effect until now and will be sent from this release on.
- Look in the oauth-service log for `a grant type it is not registered for`, and
  add the grant type to the applications it names.
