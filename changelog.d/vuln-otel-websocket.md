### Security
- **Dependency updates for three published advisories.** OpenTelemetry Go
  v1.45.0 → v1.47.0 (GO-2026-6974, GO-2026-6975) and gorilla/websocket v1.5.3 →
  the upstream fix commit d67f41855da4 (GO-2026-6278, weak PRNG for the frame
  mask key), in the server and in the agent. The rest of the go.mod change is minimum versions those releases
  require. `govulncheck ./...` reports no called vulnerability.
