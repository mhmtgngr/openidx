### Security

- **A failed request to Guacamole no longer shows its session token.** When Guacamole could not be reached, the error carried the request's address, and with it the token the access service was signed in with. Turning on the Guacamole feature for a route writes that error to the log, to the feature's record and to the administrator's answer. The address is now shown without its query string.
