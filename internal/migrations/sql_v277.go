package migrations

// Migration 277: who is assigned to an application goes with the application.
//
// Neither assignment table named applications as its parent, so deleting an
// application on any path but unpublishing left its rows behind: nothing read
// them, and an access report could still count them. The rows with no
// application are removed, and the database now removes the rest on delete.

var assignmentsFollowApplicationUp = `-- Migration 277: assignments go with their application.
DELETE FROM user_application_assignments x
 WHERE NOT EXISTS (SELECT 1 FROM applications a WHERE a.id = x.application_id);
DELETE FROM group_application_assignments x
 WHERE NOT EXISTS (SELECT 1 FROM applications a WHERE a.id = x.application_id);
CREATE INDEX IF NOT EXISTS idx_user_app_assignments_app ON user_application_assignments(application_id);
ALTER TABLE user_application_assignments DROP CONSTRAINT IF EXISTS fk_user_app_assignments_application;
ALTER TABLE user_application_assignments ADD CONSTRAINT fk_user_app_assignments_application
  FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE;
ALTER TABLE group_application_assignments DROP CONSTRAINT IF EXISTS fk_group_app_assignments_application;
ALTER TABLE group_application_assignments ADD CONSTRAINT fk_group_app_assignments_application
  FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE;
`

var assignmentsFollowApplicationDown = `-- Rollback migration 277. The rows removed had no application and are not restored.
ALTER TABLE group_application_assignments DROP CONSTRAINT IF EXISTS fk_group_app_assignments_application;
ALTER TABLE user_application_assignments DROP CONSTRAINT IF EXISTS fk_user_app_assignments_application;
DROP INDEX IF EXISTS idx_user_app_assignments_app;
`
