### Changed
- **A person in a browser sees a page when the access proxy refuses them.** A
  page load that is refused (not assigned, a role, group, policy, posture,
  country or risk rule, the cross-application barrier) or whose access has
  ended now gets a short page in Turkish or English with the same status code,
  with a "Sign out" button or, for ended access, a "Sign in again" link. XHR,
  fetch and API clients get the same JSON as before, and so does forward-auth.
  The button ends the application session and shows a signed-out page with a
  sign-in link; the OpenIDX single sign-on stays, so signing in again can use
  the same account.

### Fixed
- **The justification question reads Fetch Metadata.** A fetch that sends
  `Accept: text/html` on a route that asks for a reason is now answered 403
  `justification_required` instead of being redirected to the form. Behind
  APISIX, the `forward-auth` plugin now sends `Sec-Fetch-Mode` and
  `Sec-Fetch-Dest` to the decide endpoint, in the generated routes and in the
  reference `apisix.yaml`.

### Upgrade notes
- A script or monitor that reads the proxy's refusal as JSON while sending
  `Accept: text/html` and no `Sec-Fetch-Mode` is treated as a page load and now
  gets the page; send `Accept: application/json`.
- A `forward-auth` route you wrote yourself must list `Sec-Fetch-Mode` and
  `Sec-Fetch-Dest` in `request_headers`. Without them decide goes by `Accept`
  alone, and a fetch that sends `Accept: text/html` is redirected as before.
