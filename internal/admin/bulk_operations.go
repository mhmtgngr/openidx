package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/jitgrant"
)

// BulkOperation represents a bulk operation on multiple entities
type BulkOperation struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	Status         string          `json:"status"`
	TotalItems     int             `json:"total_items"`
	ProcessedItems int             `json:"processed_items"`
	SuccessCount   int             `json:"success_count"`
	ErrorCount     int             `json:"error_count"`
	Errors         json.RawMessage `json:"errors"`
	Parameters     json.RawMessage `json:"parameters"`
	CreatedBy      *string         `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
	CompletedAt    *time.Time      `json:"completed_at"`
}

// BulkOperationItem represents an individual item in a bulk operation
type BulkOperationItem struct {
	ID           string     `json:"id"`
	OperationID  string     `json:"operation_id"`
	EntityID     *string    `json:"entity_id"`
	EntityName   string     `json:"entity_name"`
	Status       string     `json:"status"`
	ErrorMessage string     `json:"error_message,omitempty"`
	ProcessedAt  *time.Time `json:"processed_at,omitempty"`
}

// --- Handlers ---

func (s *Service) handleCreateBulkOperation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	var req struct {
		Type       string          `json:"type"`
		UserIDs    []string        `json:"user_ids"`
		Parameters json.RawMessage `json:"parameters"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	validTypes := map[string]bool{
		"enable_users": true, "disable_users": true, "delete_users": true,
		"assign_role": true, "remove_role": true, "add_to_group": true,
		"remove_from_group": true, "reset_passwords": true,
	}
	if !validTypes[req.Type] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid operation type"})
		return
	}

	if len(req.UserIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_ids is required"})
		return
	}

	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)
	params := req.Parameters
	if params == nil {
		params = json.RawMessage("{}")
	}

	ctx := c.Request.Context()

	// Capture the org synchronously: the execution runs on a detached
	// context.Background goroutine, so it can't read the request org later.
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Create the bulk operation
	var opID string
	err = s.db.Pool.QueryRow(ctx,
		`INSERT INTO bulk_operations (type, status, total_items, parameters, created_by, org_id)
		 VALUES ($1, 'running', $2, $3, $4, $5) RETURNING id`,
		req.Type, len(req.UserIDs), params, nilIfEmpty(userIDStr), org.ID,
	).Scan(&opID)
	if err != nil {
		s.logger.Error("Failed to create bulk operation", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create operation"})
		return
	}

	// Insert items.
	//
	// The worker below is handed req.UserIDs, not these rows, so it acts on
	// every user whether or not the row exists -- and the per-user result
	// UPDATEs it writes afterwards match nothing for a missing one. A user
	// disabled or reset by a bulk operation with no item row is an action taken
	// and not recorded, on the page whose entire job is showing what was done
	// to whom. Refuse to start rather than act off the record.
	for _, uid := range req.UserIDs {
		// Look up username for display
		var username string
		_ = s.db.Pool.QueryRow(ctx, "SELECT username FROM users WHERE id = $1 AND org_id = $2", uid, org.ID).Scan(&username)
		if username == "" {
			username = uid
		}
		if _, err := s.db.Pool.Exec(ctx,
			`INSERT INTO bulk_operation_items (operation_id, entity_id, entity_name, status, org_id)
			 VALUES ($1, $2, $3, 'pending', $4)`, opID, uid, username, org.ID); err != nil {
			s.logger.Error("could not record a bulk-operation item; refusing to run the operation",
				logsafe.String("operation_id", opID), zap.Error(err))
			// The failure of the failure path: without this the operation stays
			// 'running' for ever on the bulk-operations page, over a run that
			// never started and never will.
			if _, markErr := s.db.Pool.Exec(ctx,
				`UPDATE bulk_operations SET status = 'failed', completed_at = NOW() WHERE id = $1 AND org_id = $2`,
				opID, org.ID); markErr != nil {
				s.logger.Error("could not mark a refused bulk operation as failed; it will show as running",
					logsafe.String("operation_id", opID), zap.Error(markErr))
			}
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "The operation could not be recorded in full and was not started. No users were changed.",
			})
			return
		}
	}

	// Execute the operation (org captured above and threaded into the detached goroutine)
	go s.executeBulkOperation(org.ID, opID, req.Type, req.UserIDs, params)

	c.JSON(http.StatusCreated, gin.H{"id": opID, "status": "running", "total_items": len(req.UserIDs)})
}

func (s *Service) executeBulkOperation(orgID, opID, opType string, userIDs []string, params json.RawMessage) {
	// The org must travel on the CONTEXT, not only as an argument. Every table
	// touched below is behind the FORCE-RLS belt, and the pool sets app.org_id
	// at checkout from orgctx -- on a bare context.Background it is empty, so
	// reads return nothing and writes are refused. The orgID parameter was
	// already threaded here for the SQL predicates; this puts it where the
	// database can see it too.
	ctx, cancel := context.WithTimeout(
		orgctx.With(context.Background(), orgctx.Org{ID: orgID}), 15*time.Minute)
	defer cancel()
	successCount := 0
	errorCount := 0
	cancelled := false
	var errors []map[string]string

	var paramMap map[string]string
	_ = json.Unmarshal(params, &paramMap)

	for _, uid := range userIDs {
		// Cancel used to be a lie. handleCancelBulkOperation writes
		// status = 'cancelled' on the row and this loop never read that column:
		// it walked every id it was given and then wrote 'completed' over the
		// top, so pressing Cancel on a running bulk DELETE stopped nothing and
		// left no sign it had been ignored. Check before each account.
		var status string
		if err := s.db.Pool.QueryRow(ctx,
			"SELECT status FROM bulk_operations WHERE id = $1 AND org_id = $2", opID, orgID).Scan(&status); err == nil {
			if status == "cancelled" {
				cancelled = true
				break
			}
		}

		var errMsg string

		switch opType {
		case "enable_users":
			tag, err := s.db.Pool.Exec(ctx, "UPDATE users SET enabled = true, updated_at = NOW() WHERE id = $1 AND org_id = $2", uid, orgID)
			errMsg = bulkActionResult(tag, err)
		case "disable_users":
			tag, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, orgID, "UPDATE users SET enabled = false, updated_at = NOW() WHERE id = $1 AND org_id = $2", uid, orgID)
			errMsg = bulkActionResult(tag, err)
			if errMsg == "" {
				s.revokeAfterSever(ctx, uid, "bulk disable_users")
				s.endSessionsAfterDisable(ctx, orgID, uid, "bulk disable_users")
				s.signalAfterSever(ctx, orgID, uid, "bulk disable_users")
			}
		case "delete_users":
			tag, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, orgID, "DELETE FROM users WHERE id = $1 AND org_id = $2", uid, orgID)
			errMsg = bulkActionResult(tag, err)
			if errMsg == "" {
				s.revokeAfterSever(ctx, uid, "bulk delete_users")
				s.signalAfterSever(ctx, orgID, uid, "bulk delete_users")
			}
		case "assign_role":
			roleID := paramMap["role_id"]
			if roleID == "" {
				errMsg = "role_id parameter required"
			} else {
				tag, err := s.db.Pool.Exec(ctx,
					`INSERT INTO user_roles (user_id, role_id, assigned_at, org_id) VALUES ($1, $2, NOW(), $3)
					 ON CONFLICT (user_id, role_id) DO UPDATE SET assigned_at = EXCLUDED.assigned_at, expires_at = NULL
					 WHERE user_roles.expires_at IS NOT NULL AND user_roles.expires_at <= NOW()`, uid, roleID, orgID)
				if err != nil {
					errMsg = err.Error()
				} else if tag.RowsAffected() > 0 {
					s.claimsChanged(ctx, orgID, uid, "bulk assign_role")
				}
			}
		case "remove_role":
			roleID := paramMap["role_id"]
			if roleID == "" {
				errMsg = "role_id parameter required"
			} else {
				// The token has to be cut too. The enforcement point reads the
				// role list from the "roles" claim and resolves that set's
				// permissions itself, so deleting the row alone stops only the
				// NEXT login -- a bulk "remove admin from these 400 users"
				// would leave 400 live admin tokens. Two branches of this same
				// switch already knew that (disable_users, delete_users); the
				// ones that take away a role or a group did not.
				//
				// Only on an actual removal: RowsAffected is 0 when the user
				// never held the role, and cutting there is a logout that took
				// nothing away. Outside a transaction (each Exec runs on the
				// pool), so the delete has committed by the time this runs.
				tag, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, orgID, "DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2 AND org_id = $3", uid, roleID, orgID)
				if err != nil {
					errMsg = err.Error()
				} else if tag.RowsAffected() > 0 {
					s.revokeAfterSever(ctx, uid, "bulk remove_role")
					s.claimsChanged(ctx, orgID, uid, "bulk remove_role")
				}
			}
		case "add_to_group":
			groupID := paramMap["group_id"]
			if groupID == "" {
				errMsg = "group_id parameter required"
			} else {
				tag, err := s.db.Pool.Exec(ctx,
					`INSERT INTO group_memberships (user_id, group_id, joined_at, org_id) VALUES ($1, $2, NOW(), $3)
					 ON CONFLICT (user_id, group_id) DO UPDATE SET joined_at = EXCLUDED.joined_at, expires_at = NULL
					 WHERE group_memberships.expires_at IS NOT NULL AND group_memberships.expires_at <= NOW()`, uid, groupID, orgID)
				if err != nil {
					errMsg = err.Error()
				} else if tag.RowsAffected() > 0 {
					s.claimsChanged(ctx, orgID, uid, "bulk add_to_group")
				}
			}
		case "remove_from_group":
			groupID := paramMap["group_id"]
			if groupID == "" {
				errMsg = "group_id parameter required"
			} else {
				// "groups" is a claim on the token for the same reason "roles"
				// is, so ending a membership leaves a token still asserting it.
				tag, err := s.db.Pool.Exec(ctx, "DELETE FROM group_memberships WHERE user_id = $1 AND group_id = $2 AND org_id = $3", uid, groupID, orgID)
				if err != nil {
					errMsg = err.Error()
				} else if tag.RowsAffected() > 0 {
					s.revokeAfterSever(ctx, uid, "bulk remove_from_group")
					s.claimsChanged(ctx, orgID, uid, "bulk remove_from_group")
				}
			}
		case "reset_passwords":
			tag, err := s.db.Pool.Exec(ctx, "UPDATE users SET password_must_change = true, updated_at = NOW() WHERE id = $1 AND org_id = $2", uid, orgID)
			errMsg = bulkActionResult(tag, err)
		}

		now := time.Now()
		if errMsg != "" {
			errorCount++
			errors = append(errors, map[string]string{"user_id": uid, "error": errMsg})
			s.recordBulkItem(ctx, opID, uid, orgID,
				"UPDATE bulk_operation_items SET status = 'error', error_message = $1, processed_at = $2 WHERE operation_id = $3 AND entity_id = $4 AND org_id = $5",
				errMsg, now, opID, uid, orgID)
		} else {
			successCount++
			s.recordBulkItem(ctx, opID, uid, orgID,
				"UPDATE bulk_operation_items SET status = 'success', processed_at = $1 WHERE operation_id = $2 AND entity_id = $3 AND org_id = $4",
				now, opID, uid, orgID)
		}

		// Update progress
		//silentwrite:ok the next iteration rewrites the same cumulative counts, so only a failure on the
		// final user persists -- and the terminal write below is the one that ends the run.
		_, _ = s.db.Pool.Exec(ctx,
			"UPDATE bulk_operations SET processed_items = processed_items + 1, success_count = $1, error_count = $2 WHERE id = $3 AND org_id = $4",
			successCount, errorCount, opID, orgID)
	}

	// Mark completed. The status predicate is what stops this overwriting a
	// run the administrator cancelled: the old statement wrote 'completed'
	// unconditionally, so a cancel that had already landed was erased and the
	// console showed a run that finished normally.
	errorsJSON, _ := json.Marshal(errors)
	if errors == nil {
		errorsJSON = []byte("[]")
	}
	final := "completed"
	if cancelled {
		final = "cancelled"
	}
	// This is the only statement that takes the operation out of 'running'.
	// Losing it leaves the console showing a bulk operation still in progress
	// over users it finished with minutes ago, with no way to tell.
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE bulk_operations SET status = $1, errors = $2, completed_at = NOW()
		 WHERE id = $3 AND org_id = $4 AND status <> 'cancelled'`,
		final, errorsJSON, opID, orgID); err != nil {
		s.logger.Error("bulk operation finished but its final status was not recorded; "+
			"the console will show it as still running",
			logsafe.String("operation_id", opID), zap.String("final_status", final),
			zap.Int("succeeded", successCount), zap.Int("failed", errorCount), zap.Error(err))
	}
}

// recordBulkItem writes one user's outcome onto the operation's item row.
//
// These rows are the operation's record of what happened to whom. Their errors
// were discarded, so an item could stay 'pending' for ever while the run's own
// success_count counted it -- an operation reporting ten successes above ten
// rows that say nothing was done. The action itself already happened and is
// counted correctly; what is lost is the per-user evidence, so this says so
// rather than leaving the two halves to disagree in silence.
func (s *Service) recordBulkItem(ctx context.Context, opID, uid, orgID, sql string, args ...interface{}) {
	if _, err := s.db.Pool.Exec(ctx, sql, args...); err != nil {
		s.logger.Error("bulk operation acted on a user but could not record the outcome against them",
			logsafe.String("operation_id", opID), logsafe.String("user_id", uid),
			logsafe.String("org_id", orgID), zap.Error(err))
	}
}

// bulkActionResult turns one action's outcome into an error string.
//
// An action that matched no row is an error. `UPDATE users SET enabled = false
// WHERE id = $1 AND org_id = $2` against an id outside the caller's
// organization affects nothing and returns no error, so every such item used to
// be recorded 'success': a bulk disable over fifty foreign ids reported fifty
// successes and changed nothing. Same shape as v154's ExecuteLifecycleWorkflow,
// which reported a completed run having touched no account.
func bulkActionResult(tag pgconn.CommandTag, err error) string {
	if err != nil {
		return err.Error()
	}
	if tag.RowsAffected() == 0 {
		return "no matching user in this organization"
	}
	return ""
}

func (s *Service) handleListBulkOperations(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, ok := requireOrg(c)
	if !ok {
		return
	}

	// The org term. Without it this list returned every organization's bulk
	// runs -- their type ("delete_users"), their counts, and the role or group
	// id each applied.
	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, COALESCE(type, ''), COALESCE(status, ''), COALESCE(total_items, 0),
		        COALESCE(processed_items, 0), COALESCE(success_count, 0), COALESCE(error_count, 0),
		        COALESCE(errors, '[]'), COALESCE(parameters, '{}'), created_by, created_at, completed_at
		 FROM bulk_operations WHERE org_id = $1 ORDER BY created_at DESC LIMIT 50`, org.ID)
	if err != nil {
		s.logger.Error("Failed to list bulk operations", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list operations"})
		return
	}
	defer rows.Close()

	var ops []BulkOperation
	for rows.Next() {
		var op BulkOperation
		if err := rows.Scan(&op.ID, &op.Type, &op.Status, &op.TotalItems, &op.ProcessedItems,
			&op.SuccessCount, &op.ErrorCount, &op.Errors, &op.Parameters,
			&op.CreatedBy, &op.CreatedAt, &op.CompletedAt); err != nil {
			s.logger.Warn("skipping unreadable bulk operation row", zap.Error(err))
			continue
		}
		ops = append(ops, op)
	}
	if ops == nil {
		ops = []BulkOperation{}
	}
	c.JSON(http.StatusOK, gin.H{"data": ops})
}

func (s *Service) handleGetBulkOperation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	var op BulkOperation
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id, COALESCE(type, ''), COALESCE(status, ''), COALESCE(total_items, 0),
		        COALESCE(processed_items, 0), COALESCE(success_count, 0), COALESCE(error_count, 0),
		        COALESCE(errors, '[]'), COALESCE(parameters, '{}'), created_by, created_at, completed_at
		 FROM bulk_operations WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(&op.ID, &op.Type, &op.Status, &op.TotalItems, &op.ProcessedItems,
		&op.SuccessCount, &op.ErrorCount, &op.Errors, &op.Parameters,
		&op.CreatedBy, &op.CreatedAt, &op.CompletedAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Operation not found"})
		return
	}

	// Fetch items. entity_name is the USERNAME the item acted on, so this list
	// is a directory extract: without the org term, opening another
	// organization's run returned their accounts, one row each, with what was
	// done to them and why it failed.
	itemRows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, operation_id, entity_id, COALESCE(entity_name, ''), COALESCE(status, ''),
		        COALESCE(error_message, ''), processed_at
		 FROM bulk_operation_items WHERE operation_id = $1 AND org_id = $2 ORDER BY entity_name`, id, org.ID)
	if err == nil {
		defer itemRows.Close()
		var items []BulkOperationItem
		for itemRows.Next() {
			var item BulkOperationItem
			if err := itemRows.Scan(&item.ID, &item.OperationID, &item.EntityID, &item.EntityName,
				&item.Status, &item.ErrorMessage, &item.ProcessedAt); err != nil {
				// error_message is NULL on every pending and every SUCCESSFUL
				// item, and it was scanned into a plain string with `continue`
				// on failure -- so this list showed only the items that had
				// already failed, and a run that succeeded looked empty. The
				// same defect v154 found in the lifecycle run log, in a
				// different file. COALESCEd above; a skip is now a logged fault.
				s.logger.Warn("skipping unreadable bulk operation item", zap.Error(err))
				continue
			}
			items = append(items, item)
		}
		if items == nil {
			items = []BulkOperationItem{}
		}
		c.JSON(http.StatusOK, gin.H{"operation": op, "items": items})
		return
	}

	c.JSON(http.StatusOK, gin.H{"operation": op, "items": []interface{}{}})
}

func (s *Service) handleCancelBulkOperation(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	tag, err := s.db.Pool.Exec(c.Request.Context(),
		`UPDATE bulk_operations SET status = 'cancelled', completed_at = NOW()
		 WHERE id = $1 AND org_id = $2 AND status IN ('pending', 'running')`, id, org.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to cancel operation"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Operation not found or already completed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Operation cancelled"})
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
