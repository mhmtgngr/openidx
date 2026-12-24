### Security

- **A recovered panic logs no credentials in any service.** In debug mode, and on a broken connection in every mode, the admin, audit, gateway, governance, identity, OAuth and provisioning services wrote the request to the log with every header but `Authorization`: cookies, API keys and service tokens. The headers and the query are now emptied before the panic is logged, as the access service already does.
