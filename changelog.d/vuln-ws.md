### Security

- The admin console's build and test tooling now uses ws 8.23 (GHSA-37g9-w4hg-h9qr, memory exhaustion through unbounded pong replies). The console served to browsers does not include ws.
