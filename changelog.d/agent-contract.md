### Added

- `api/agent-v1.yaml` describes the API between the agents and the access
  service, and CI checks both sides against it.

### Fixed

- **Remote support works for devices of every organization.** A device's
  consent and its connection were looked up in the default organization, so on
  an installation with several organizations a device in any other one got
  "session not found".
