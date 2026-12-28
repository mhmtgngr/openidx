### Added

- Email branding (Email Templates → Branding) now shows in the built-in mails:
  logo, header, footer and colors. It was saved and never used. A template you
  have edited keeps its own look.

### Changed

- "Bind sessions to IP address" now works. A browser session used from another
  address must sign in again. Desktop and mobile apps, and applications that
  refresh sessions from their own server, are not affected.
- The Security tab shows "terminate oldest" and "0 = the default of 10" for
  concurrent sessions, which is what applies when nothing is set.

### Removed

- The "Remember me duration" setting. No sign-in page offers "remember me", so
  it did nothing.

### Fixed

- Organizations created after the first one had an empty Email Templates page.
  They now get the default templates.

### Upgrade notes

- If "Bind sessions to IP address" is already on, it starts to apply: people on
  mobile networks or a VPN will be asked to sign in more often. Turn it off
  under Settings → Security if you do not want that.
- If email branding was saved earlier, mails start to use it. A logo URL that
  does not start with `https://` is ignored, and so is the rest of that branding,
  until you save it again.
- If the Security tab was saved with "Deny New Login" and 0 sessions, sign-ins
  are refused at 10 sessions. Check that this is what you want.
