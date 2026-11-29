### Fixed
- **A new PAM connection could not be opened from its tenth Guacamole id on.**
  The launch URL carried the bare connection id (`#/client/86`). Guacamole's
  web client reads that segment as base64 of `id, type, data source` and only
  treats it as a bare id when the decode fails; `1` fails to decode, `86` does
  not (it decodes to one stray byte with no type), and the tunnel was refused
  with "Illegal identifier - unknown type". So the first nine connections
  opened and every one created after them did not, which is why a freshly
  imported entry never launched. The URL now carries the encoded identifier.
