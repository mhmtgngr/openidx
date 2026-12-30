### Security
- **A PAM entry's hostname is judged like a published application's address.**
  Creating, editing, importing or launching an entry, putting it on the OpenZiti
  overlay, reading its RDP certificate, checking its port for a diagnosis and
  opening the browser terminal refuse loopback, link-local and reserved
  addresses and the platform's own addresses, also behind a name. Private
  addresses work as before. An import skips a refused target and says so.

  Upgrade note: an entry whose hostname is refused no longer launches; give it
  an address of the target itself. A hostname that the access service cannot
  look up is refused for a direct entry. For an entry on the overlay it is left
  to the routers that host it.
