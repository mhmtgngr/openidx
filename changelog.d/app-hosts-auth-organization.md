### Fixed
- **Sign-in on an application host runs in the route's organization.** The
  `/access/.auth/` paths (sign-in, callback, sign-out, session, providers,
  justification) took their organization from the client's `X-Org-Slug` or from
  the default organization. A route of another organization could not sign in
  through its identity provider, was offered the default organization's
  providers, and had its sign-in audit records filed there; with the
  default-organization fallback off, every one of these paths answered 400.

### Upgrade notes
- On installs with several organizations, audit events for sign-ins on an
  application host appear in the route's organization from this release on;
  earlier events stay where they were filed.
- A database error while looking up the route now answers 503 on these paths.
- With the fallback off, the token exchange with the OAuth service still names
  no organization, so this change alone does not make sign-in work there.
