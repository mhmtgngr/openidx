### Security

- **With `ACCESS_ASSIGNMENT_ENFORCE` on, a sign-in whose organization cannot be resolved is refused.** The assignment check was skipped for it. It now answers 503, as it does when the application cannot be looked up. In report mode nothing changes.
