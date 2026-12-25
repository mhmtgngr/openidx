### Fixed

- Sign-ins, failed sign-ins, second factors and sign-outs are recorded in the
  audit log of the person's organization. With more than one organization they
  were recorded in the default one, so an organization's administrator did not
  see them.
- The alerts on failed sign-ins and on token refresh failures could never fire,
  and the sign-in dashboard was empty: nothing counted either. Both are counted.

### Added

- Every alert links to a section that says what to do, and there are four
  service objectives with a dashboard:
  [Alerts and service objectives](https://mhmtgngr.github.io/openidx/deployment/alerts/).
- The Helm chart alerts when a backup fails or none has succeeded for `backup.staleAfterHours`.

### Upgrade notes

- Records written before this release stay where they are. In an installation
  with several organizations, older sign-ins of all of them are in the default
  organization's audit log.
- The alert `HighAuthFailureRate` now fires, at more than ten failed sign-ins a
  minute by one method. Raise the threshold if that is normal for you.
