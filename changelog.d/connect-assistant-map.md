### Added
- **A person can ask where they can go, and what they hold.** Two read-only
  routes start the connect assistant. `GET /api/v1/access/my/destinations?q=`
  searches the signed-in person's own map (the My Network rows, the
  privileged entries they hold an unexpired grant on, and the quick links at
  or below their role) by name, tag, folder or address, in either Turkish or
  plain spelling ("IK" finds "İK Portalı"), and returns at most eight places,
  or the folders themselves when the question names one (every folder of that name, when several share it). A place the person may not
  see answers exactly like one that does not exist, and addresses, tags and
  descriptions are never returned. `GET /api/v1/access/my/entitlements` lists
  the applications assigned to them, the privileged entries they hold with how
  the grant reaches them and when it ends (flagged when inside seven days), and
  their own access requests. No model is involved.
