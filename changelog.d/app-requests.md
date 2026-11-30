### Added
- **Ask IT for an application that is not on your map.** When "Where do you
  want to go?" finds nothing, the person can send a request in their own words
  (name, optional address, reason): `POST /api/v1/access/my/app-requests`. A
  second request for the same name (compared folded) joins the first instead
  of opening another; the answer is the same whatever exists, so it tells
  nothing about applications the person cannot see; the server never fetches
  the address; three a day per person. The connect assistant can offer the same
  as a card (`offer_app_request`, card kind `app_request`, sent with the person's
  click). Operators see "Requested applications" on the Applications page
  (`GET /app-requests`), most asked-for first with who asked and why, and
  resolve a request with the application that answers it or reject it with a
  note (`POST /app-requests/:id/decide`). Requesters see the outcome in `GET
  /my/app-requests` and `GET /my/entitlements` (`app_requests`). Migration 268
  adds the kind to `agentic_proposals` and `agentic_intents`; requests lapse
  after 30 days.
