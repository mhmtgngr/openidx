### Fixed

- Deleting an application removes who is assigned to it, on every path. Before, only unpublishing did, and the leftover rows stayed in the assignment tables.

### Upgrade notes

- Migration 277 (`assignments_follow_application`) deletes user and group assignments whose application no longer exists, and makes both tables reference `applications` with `ON DELETE CASCADE`. A rollback does not bring those rows back; they granted nothing.
