### Security
- **A PAM entry's settings can no longer redirect a session, write on the broker
  or open a way around the entry's policy.** Settings for load balancing and
  preconnection, a VNC repeater or listener, Wake-on-LAN, VNC audio, printing,
  static channels, SFTP and recording or typescript paths are refused when an
  entry is saved and are not sent to the broker. So are the credential,
  certificate, clipboard, drive and file transfer settings that the entry's own
  fields decide, which were accepted and ignored. A recorded session is never
  sent `recording-exclude-output`, `-mouse` or `-touch`. An RDP gateway
  (`gateway-*`) and `password-regex` are set by administrators only; a gateway
  is checked like the hostname and is never used by an entry on the OpenZiti
  overlay.

  Upgrade note: an entry that relied on one of these settings connects without
  it. An API client that sends one gets a 400 with `setting_not_allowed`; an
  unchanged value an entry already holds is accepted. An entry with an RDP
  gateway must have the gateway removed before Ziti reach is enabled.
