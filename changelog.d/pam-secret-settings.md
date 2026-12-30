### Security
- **A PAM entry's settings no longer return the secrets kept in them.** A
  gateway password or another secret value reads as
  `__openidx_stored_secret__`, for administrators too, and saving that value
  keeps the stored one. An API client that read a secret from `settings` no
  longer can.
