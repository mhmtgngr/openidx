### Changed
- **Release images are stamped only from their tag.** The `X.Y.Z`, `X.Y`, `X`
  and `stable` names go to the images the tag's own build pushed (also published
  as `:from-vX.Y.Z`); a Docker Build run dispatched with a version from a branch
  now fails.

### Security
- **CI actions are pinned to commits.** Every GitHub Action is used at a commit
  SHA, and a check refuses one on a tag or a branch.
