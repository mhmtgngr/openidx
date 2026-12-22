# 0005 — Web application access: the identity-aware proxy as the only zero-install path, and retiring BrowZer

- **Status:** Proposed
- **Date:** 2026-12-22
- **Approved by:** _pending_ — @mhmtgngr decides. Drafted by an AI agent from
  [docs/plans/2026-12-22-tarayici-erisim-katmani-design.md](../plans/2026-12-22-tarayici-erisim-katmani-design.md)
  (in Turkish), which holds the evidence and the open decisions. Nothing here
  is decided until the maintainer confirms it in writing. Numbers 0003 and
  0004 are taken by open drafts (PR #1171, PR #1199).

## Context

Code was read at `main` `8957acd`, not run.

- OpenIDX reaches a web application without an install in two ways. BrowZer
  tunnels from inside the browser with a third-party runtime; OpenIDX takes no
  decision per request there, and the kill switch reaches it only through the
  overlay: it deletes the user's Ziti sessions and, when the account is
  disabled, the Ziti identity. The identity-aware proxy in access-service is OpenIDX's own
  code and decides on every request, either carrying the traffic itself
  (`handleProxy`) or answering an APISIX forward-auth call.
- The BrowZer upstream repositories were archived on 2026-12-07. OpenIDX runs
  its image by the `latest` tag and never starts it in CI.
- A service worker cannot see WebSocket traffic, is absent on the first
  navigation and runs where an attacker's script runs. The working agreement
  (section 3.2) requires that what is shown as a control is enforced; this
  draft reads that as ruling out a control that exists only in the client.
- The proxy path has defects of its own, reported to the maintainer privately
  under `SECURITY.md`. By code reading it also cannot dial a service that a
  connector hosts.
- Pending: the 2026-12-14 design (PR #1322); ADR 0002 (Proposed), whose plan
  and issue #975 route a vendor's clientless access through BrowZer; ADR 0003
  and 0004.

## Options

1. **Keep both paths.** BrowZer stays, pinned by digest and off by default. No
   migration; keeps a path without an upstream and without per-request
   decisions.
2. **Own a browser runtime**: fork BrowZer or write an overlay client for the
   browser. Ends the tunnel past the proxy, so the per-request decision, the
   record and the kill are lost.
3. **The identity-aware proxy is the only zero-install path to web
   applications.** OpenZiti stays as the way the proxy reaches dark origins,
   the installed agent's tunnel stays as the second path for routes marked
   fully dark, and the browser is a standard client.
4. **Every web session in a remote browser.** Strongest isolation; its cost is
   not measured, and with the pixel-streaming stacks available under
   compatible licences a passkey ceremony inside the application cannot reach
   the user's authenticator.

## Decision (proposed)

Option 3: the identity-aware proxy becomes the only zero-install path to web
applications, BrowZer is retired once existing routes have moved, and OpenIDX
does not own an in-browser overlay runtime. This ADR decides nothing else.

## Consequences

- Easier: one path to test in CI, in OpenIDX's own code, and one place where
  the decision, the kill switch and the audit record apply.
- TLS ends at the proxy, and the proxy sees plaintext. Its overlay identity
  may dial the dark services on its routes, and the same process today holds
  the Ziti administrator password and the vault key. It is the single
  high-value target and the single point of failure for web access. The
  independent penetration test that M1 requires (#959) has no vendor, budget
  or date yet, and its suggested scope does not name the proxy path.
- Controls labelled "enforced" are evaluated at the proxy. Those that rest on
  what the browser sends (the request fence between applications, the cookie
  prefix, proof of presence) are labelled so, and nothing injected into a page
  is called enforcement.
- Existing BrowZer routes need a migration, and the tunnel no longer ends in
  the browser. ADR 0002's plan, issue #975, `docs/VENDOR-ACCESS-ROADMAP.md`,
  `docs/PUBLISHING_A_SERVICE.md` and the README maturity row rely on BrowZer
  and need revising.
- Where APISIX forward-auth carries the data, the controls that need the data
  path (cutting open connections, response headers, the request fence, the
  journal) do not apply until the route moves onto the built-in proxy.
- Applications published under one registered domain are same-site: the right
  to publish becomes the right to run script in the same site as every other
  published application.
- Not decided here: the order of work and its relation to M1 (design
  document, decision 2), hostnames (6) and the extension pilot (4). The agent
  lane, session binding and the isolated tier are unplanned directions in the
  design document; each waits for its own ADR.
