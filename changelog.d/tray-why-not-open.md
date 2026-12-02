### Added

- Tray: when a connection from **Connections** does not open for a reason the tray has no flow for, it asks the server why and shows the steps in plain words (network, agent, tunnel, device trust, you, access, the server: ✓ / ✗ / –) and the first thing to fix. When a security check failed, it offers to wait up to a minute for the device's next report and says how it came out. The words are the console's, in English and Turkish; only codes come from the server. The target diagnosis answer now carries `reported_at`.
