### Security

- On Windows, the device's overlay key (`ziti-identity.json`) and its enrollment
  JWT can no longer be read by ordinary accounts. The service closes files an
  older agent left open. The JWT is deleted once it is used.

### Changed

- On Windows, the tray and the desktop app no longer read the overlay key. They
  ask the OpenIDX service for a connection, for remote support and for network
  apps. Only people signed in at the machine can ask.
