### Fixed
- **A recovered panic in the access service logs no credentials.** In debug
  mode, and on a broken connection in every mode, the service router wrote the
  request to the log with every header but `Authorization`: session and gate
  cookies, API keys and service tokens. The headers and the query are now
  emptied before the panic is logged, as on an application host.
