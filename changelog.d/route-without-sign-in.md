### Fixed

- **A route that asks for no sign-in says which of its settings are not enforced.** Roles, groups, policies, posture, device trust, countries, the risk limit and the purpose question need a signed-in person, and were stored without a word. The route API now names them in `warning`, and the console shows that text and a note under the sign-in switch.
