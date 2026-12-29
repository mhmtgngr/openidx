### Fixed

- **An install without the Ziti overlay can publish applications again.** The configuration names a controller and a BrowZer router on every install. With some resolvers, Docker's among them, looking up a service that does not run fails instead of answering "no such host", and every publish target was then refused as unverifiable. While the overlay is off, its hosts are refused as targets by name and no longer hold up the others. A host the access service does connect to still does, and the log now names it.
