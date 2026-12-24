### Added
- **The route form sets a route's browser-facing settings.** The create and edit forms have a "Browser access to this application" section with the CORS preflight mode (refuse, proxy or forward), the allowed origins, and the switches that turn off the frame-ancestors and nosniff headers the proxy adds. Edit shows the stored values.
- Saving a proxy or forward mode without an origin is refused by the server, and the form shows its sentence.

### Upgrade notes
- New routes created in the form default to refuse, no origins, and both headers left on, as the API does. Saving an existing route in the form sends its four settings back as they are shown, so a route configured through the API keeps its values.
