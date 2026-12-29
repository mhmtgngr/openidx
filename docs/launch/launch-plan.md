# Launch plan

> **Draft for the maintainer.** Nothing has been posted. **Do not start before
> milestone M1 exits** ([ROADMAP.md](../../ROADMAP.md),
> [#973](https://github.com/mhmtgngr/openidx/issues/973)).

## Before the first post

- [ ] M1 has exited, with its evidence.
- [ ] Every claim in the post drafts has been checked again against the code,
      the [maturity matrix](../../README.md#feature-maturity) and the
      [comparison page](../docs/guide/comparison.md).
- [ ] The documentation site is published.
- [ ] The [guides](../docs/guide/first-sso.md) have been re-run on the release
      being announced.
- [ ] GitHub Discussions is on, and someone can answer for a week.

## Channels, in order

Read each channel's own rules before posting; they are not repeated here.

| Step | Channel | What to post | Why |
|---|---|---|---|
| 1 | OpenZiti community forum | How OpenIDX uses OpenZiti for its optional network overlay, with the [network post](posts/kill-switch.md) | The overlay is OpenZiti; ask for criticism |
| 2 | Turkish security communities and events | A talk or post in Turkish: data on your own servers, KVKK questions | The [target reader](../docs/guide/who-it-is-for.md) |
| 3 | r/selfhosted | The lite install, its limits, one guide | Self-hosters try things and report what breaks |
| 4 | Show HN | A short factual post and a link to the repository | Wide feedback; post when the maintainer can answer all day |
| 5 | awesome-selfhosted and awesome zero-trust lists | A pull request to each | Lasting discovery; check each list's entry conditions first |

## Posts, one per pillar

- [Tenant isolation in the database](posts/tenant-isolation.md) (identity)
- [Recorded, time-limited server access](posts/privileged-access.md)
  (privileged access)
- [One kill switch](posts/kill-switch.md) (network and the whole)

## What every post says

- Beta. No generally available feature.
- One maintainer, no paid support.
- What has and has not been tested by others: state the penetration test's
  status as it is on the day.
- No "certified", and no claim that using it makes anyone compliant.

## Measures

Record these on the day before, and again after 7 and 30 days.

| Measure | Source |
|---|---|
| Stars and forks | The repository page |
| Installs | Release download and image pull counts, where GitHub shows them. Neither counts installs; say so when reporting |
| Pilot requests | Messages and issues received ([offer](../design-partner/offer.md)) |
| Outside issues and pull requests | GitHub |
