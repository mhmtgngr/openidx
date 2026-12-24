### Fixed
- **An answer the application did not finish is no longer delivered as a whole
  one.** When the application's connection broke partway through a response of
  unknown length, the access service's panic recovery took the proxy's abort for
  an ordinary panic and the response was ended cleanly: a truncated download
  looked complete and a partial page could be cached. The client's connection
  (or HTTP/2 stream) is now broken off, so it sees an error.
- A panic on an application host no longer leaves the request's headers or query
  for the recovery's log.
