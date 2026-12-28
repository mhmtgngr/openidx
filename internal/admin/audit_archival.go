package admin

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// RetentionPolicy defines how long to keep audit events
type RetentionPolicy struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	EventCategory  string    `json:"event_category"`
	RetentionDays  int       `json:"retention_days"`
	ArchiveEnabled bool      `json:"archive_enabled"`
	ArchiveFormat  string    `json:"archive_format"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AuditArchive represents a compressed archive of audit events
type AuditArchive struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	DateRangeStart *time.Time `json:"date_range_start"`
	DateRangeEnd   *time.Time `json:"date_range_end"`
	EventCount     int        `json:"event_count"`
	FileSize       int64      `json:"file_size"`
	FilePath       string     `json:"file_path"`
	Format         string     `json:"format"`
	Status         string     `json:"status"`
	CreatedBy      *string    `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
}

// --- Handlers ---

func (s *Service) handleListRetentionPolicies(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, name, event_category, retention_days, archive_enabled, archive_format, enabled, created_at, updated_at
		 FROM audit_retention_policies WHERE org_id = $1 ORDER BY name`, org.ID)
	if err != nil {
		s.logger.Error("Failed to list retention policies", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list policies"})
		return
	}
	defer rows.Close()

	var policies []RetentionPolicy
	for rows.Next() {
		var p RetentionPolicy
		if err := rows.Scan(&p.ID, &p.Name, &p.EventCategory, &p.RetentionDays,
			&p.ArchiveEnabled, &p.ArchiveFormat, &p.Enabled, &p.CreatedAt, &p.UpdatedAt); err != nil {
			continue
		}
		policies = append(policies, p)
	}
	if policies == nil {
		policies = []RetentionPolicy{}
	}
	c.JSON(http.StatusOK, gin.H{"data": policies})
}

func (s *Service) handleCreateRetentionPolicy(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	var req struct {
		Name           string `json:"name"`
		EventCategory  string `json:"event_category"`
		RetentionDays  int    `json:"retention_days"`
		ArchiveEnabled bool   `json:"archive_enabled"`
		ArchiveFormat  string `json:"archive_format"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if req.Name == "" || req.RetentionDays <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and retention_days (>0) are required"})
		return
	}
	if req.EventCategory == "" {
		req.EventCategory = "all"
	}
	if req.ArchiveFormat == "" {
		req.ArchiveFormat = "json_gz"
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	var id string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`INSERT INTO audit_retention_policies (name, event_category, retention_days, archive_enabled, archive_format, org_id)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		req.Name, req.EventCategory, req.RetentionDays, req.ArchiveEnabled, req.ArchiveFormat, org.ID,
	).Scan(&id)
	if err != nil {
		s.logger.Error("Failed to create retention policy", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create policy"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "message": "Policy created"})
}

func (s *Service) handleUpdateRetentionPolicy(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	id := c.Param("id")
	var req struct {
		Name           *string `json:"name"`
		EventCategory  *string `json:"event_category"`
		RetentionDays  *int    `json:"retention_days"`
		ArchiveEnabled *bool   `json:"archive_enabled"`
		ArchiveFormat  *string `json:"archive_format"`
		Enabled        *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	sets := []string{"updated_at = NOW()"}
	args := []interface{}{}
	argIdx := 1

	if req.Name != nil {
		sets = append(sets, fmt.Sprintf("name = $%d", argIdx))
		args = append(args, *req.Name)
		argIdx++
	}
	if req.EventCategory != nil {
		sets = append(sets, fmt.Sprintf("event_category = $%d", argIdx))
		args = append(args, *req.EventCategory)
		argIdx++
	}
	if req.RetentionDays != nil {
		sets = append(sets, fmt.Sprintf("retention_days = $%d", argIdx))
		args = append(args, *req.RetentionDays)
		argIdx++
	}
	if req.ArchiveEnabled != nil {
		sets = append(sets, fmt.Sprintf("archive_enabled = $%d", argIdx))
		args = append(args, *req.ArchiveEnabled)
		argIdx++
	}
	if req.ArchiveFormat != nil {
		sets = append(sets, fmt.Sprintf("archive_format = $%d", argIdx))
		args = append(args, *req.ArchiveFormat)
		argIdx++
	}
	if req.Enabled != nil {
		sets = append(sets, fmt.Sprintf("enabled = $%d", argIdx))
		args = append(args, *req.Enabled)
		argIdx++
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	args = append(args, id, org.ID)
	// SECURITY: Column names in 'sets' are hardcoded string literals from the if-blocks above,
	// not user input. This is safe from SQL injection.
	query := fmt.Sprintf("UPDATE audit_retention_policies SET %s WHERE id = $%d AND org_id = $%d",
		joinSetClauses(sets), argIdx, argIdx+1)

	tag, err := s.db.Pool.Exec(c.Request.Context(), query, args...)
	if err != nil {
		s.logger.Error("Failed to update retention policy", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update policy"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Policy not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Policy updated"})
}

func (s *Service) handleDeleteRetentionPolicy(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	id := c.Param("id")
	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	tag, err := s.db.Pool.Exec(c.Request.Context(),
		"DELETE FROM audit_retention_policies WHERE id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete policy"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Policy not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Policy deleted"})
}

func (s *Service) handleCreateAuditArchive(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	var req struct {
		Name           string `json:"name"`
		DateRangeStart string `json:"date_range_start"`
		DateRangeEnd   string `json:"date_range_end"`
		Category       string `json:"category"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if req.Name == "" || req.DateRangeStart == "" || req.DateRangeEnd == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name, date_range_start, and date_range_end are required"})
		return
	}

	start, err1 := time.Parse(time.RFC3339, req.DateRangeStart)
	end, err2 := time.Parse(time.RFC3339, req.DateRangeEnd)
	if err1 != nil || err2 != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid date format (use RFC3339)"})
		return
	}

	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	// Capture the org before the insert: v141 gave audit_archives an org_id and
	// the row needs it, and archive creation then runs on a detached
	// context.Background goroutine that cannot read the request org later.
	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	var archiveID string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`INSERT INTO audit_archives (name, date_range_start, date_range_end, status, created_by, org_id)
		 VALUES ($1, $2, $3, 'creating', $4, $5) RETURNING id`,
		req.Name, start, end, nilIfEmpty(userIDStr), org.ID,
	).Scan(&archiveID)
	if err != nil {
		s.logger.Error("Failed to create audit archive", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create archive"})
		return
	}

	// Run archive creation in background (scoped to the creating admin's org)
	go s.createAuditArchive(org.ID, archiveID, start, end, req.Category)

	c.JSON(http.StatusCreated, gin.H{"id": archiveID, "status": "creating"})
}

func (s *Service) createAuditArchive(orgID, archiveID string, start, end time.Time, category string) {
	// Use timeout context for archive creation (can be long-running).
	//
	// The org has to be re-attached here. This goroutine is detached from the
	// request, and audit_events sits behind the FORCE-RLS belt: on a bare
	// context.Background the pool sets no app.org_id at checkout, the policy
	// matches nothing, and every query below returns zero rows -- so the
	// archive completed, reported event_count 0, and said nothing was wrong.
	// Carrying the org rather than bypassing RLS keeps the boundary: an
	// archive can only ever contain the events of the org that asked for it.
	ctx, cancel := context.WithTimeout(
		orgctx.With(context.Background(), orgctx.Org{ID: orgID}), 30*time.Minute)
	defer cancel()

	// Query events in date range, scoped to the org the archive belongs to.
	query := `SELECT id, timestamp, event_type, category, action, outcome, actor_id, actor_type,
	          actor_ip, target_id, target_type, resource_id, details, session_id, request_id
	          FROM audit_events WHERE timestamp >= $1 AND timestamp < $2 AND org_id = $3`
	args := []interface{}{start, end, orgID}

	if category != "" && category != "all" {
		query += " AND category = $4"
		args = append(args, category)
	}
	query += " ORDER BY timestamp"

	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		s.logger.Error("Failed to query audit events for archive", zap.Error(err))
		s.recordArchiveState(ctx, archiveID, orgID, "failed",
			"UPDATE audit_archives SET status = 'failed' WHERE id = $1 AND org_id = $2", archiveID, orgID)
		return
	}
	defer rows.Close()

	// Create archive directory
	archiveDir := "/tmp/openidx-archives"
	_ = os.MkdirAll(archiveDir, 0750)
	filePath := filepath.Join(archiveDir, fmt.Sprintf("audit_%s.json.gz", archiveID))

	file, err := os.Create(filePath)
	if err != nil {
		s.logger.Error("Failed to create archive file", zap.Error(err))
		s.recordArchiveState(ctx, archiveID, orgID, "failed",
			"UPDATE audit_archives SET status = 'failed' WHERE id = $1 AND org_id = $2", archiveID, orgID)
		return
	}
	defer file.Close()

	gzWriter := gzip.NewWriter(file)
	defer gzWriter.Close()

	eventCount := 0
	_, _ = gzWriter.Write([]byte("[\n"))

	for rows.Next() {
		var id, eventType, cat, action, outcome string
		var ts time.Time
		var actorID, actorType, actorIP, targetID, targetType, resourceID, sessionID, requestID *string
		var details json.RawMessage

		if err := rows.Scan(&id, &ts, &eventType, &cat, &action, &outcome,
			&actorID, &actorType, &actorIP, &targetID, &targetType, &resourceID,
			&details, &sessionID, &requestID); err != nil {
			continue
		}

		event := map[string]interface{}{
			"id": id, "timestamp": ts, "event_type": eventType,
			"category": cat, "action": action, "outcome": outcome,
			"actor_id": actorID, "actor_type": actorType, "actor_ip": actorIP,
			"target_id": targetID, "target_type": targetType, "resource_id": resourceID,
			"details": details, "session_id": sessionID, "request_id": requestID,
		}

		if eventCount > 0 {
			_, _ = gzWriter.Write([]byte(",\n"))
		}
		eventJSON, _ := json.Marshal(event)
		_, _ = gzWriter.Write(eventJSON)
		eventCount++
	}

	_, _ = gzWriter.Write([]byte("\n]"))
	_ = gzWriter.Close()

	// Get file size
	stat, _ := os.Stat(filePath)
	var fileSize int64
	if stat != nil {
		fileSize = stat.Size()
	}

	// file_path is the only pointer to the archive on disk. Without it the
	// export exists, holds this tenant's audit events, and nothing in the
	// product knows where -- an unreferenced copy of audit data that no
	// retention job will ever collect. And 'completed' is what takes the
	// archive out of the state the console renders as still running.
	s.recordArchiveState(ctx, archiveID, orgID, "completed",
		`UPDATE audit_archives SET status = 'completed', event_count = $1, file_size = $2, file_path = $3
		 WHERE id = $4 AND org_id = $5`,
		eventCount, fileSize, filePath, archiveID, orgID)
}

// recordArchiveState moves an archive job to a terminal state and says so when
// it cannot.
//
// This runs on a detached goroutine, so there is no caller to answer: the only
// thing an unrecorded outcome can do is be visible. All three writes discarded
// their error, and every one of them is the statement that ends the job --
// lose it and the archive sits in the console as "in progress" for ever, over
// work that finished or failed long ago.
func (s *Service) recordArchiveState(ctx context.Context, archiveID, orgID, state, sql string, args ...interface{}) {
	if _, err := s.db.Pool.Exec(ctx, sql, args...); err != nil {
		s.logger.Error("audit archive reached a terminal state that could not be recorded; "+
			"the console will show it as still running",
			logsafe.String("archive_id", archiveID), logsafe.String("org_id", orgID),
			zap.String("state", state), zap.Error(err))
	}
}

func (s *Service) handleListAuditArchives(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, name, date_range_start, date_range_end, event_count, file_size, file_path,
		        format, status, created_by, created_at
		 FROM audit_archives WHERE org_id = $1 ORDER BY created_at DESC LIMIT 50`, org.ID)
	if err != nil {
		s.logger.Error("Failed to list audit archives", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list archives"})
		return
	}
	defer rows.Close()

	var archives []AuditArchive
	for rows.Next() {
		var a AuditArchive
		if err := rows.Scan(&a.ID, &a.Name, &a.DateRangeStart, &a.DateRangeEnd,
			&a.EventCount, &a.FileSize, &a.FilePath, &a.Format, &a.Status,
			&a.CreatedBy, &a.CreatedAt); err != nil {
			continue
		}
		archives = append(archives, a)
	}
	if archives == nil {
		archives = []AuditArchive{}
	}
	c.JSON(http.StatusOK, gin.H{"data": archives})
}

func (s *Service) handleGetAuditArchive(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	id := c.Param("id")
	var a AuditArchive
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id, name, date_range_start, date_range_end, event_count, file_size, file_path,
		        format, status, created_by, created_at
		 FROM audit_archives WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(&a.ID, &a.Name, &a.DateRangeStart, &a.DateRangeEnd, &a.EventCount, &a.FileSize,
		&a.FilePath, &a.Format, &a.Status, &a.CreatedBy, &a.CreatedAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Archive not found"})
		return
	}
	c.JSON(http.StatusOK, a)
}

func (s *Service) handleRestoreAuditArchive(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	id := c.Param("id")
	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	var filePath, status string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		"SELECT file_path, status FROM audit_archives WHERE id = $1 AND org_id = $2", id, org.ID,
	).Scan(&filePath, &status)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Archive not found"})
		return
	}
	if status != "completed" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Archive is not in completed state"})
		return
	}

	// Read and decompress the archive
	file, err := os.Open(filePath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Archive file not accessible"})
		return
	}
	defer file.Close()

	gzReader, err := gzip.NewReader(file)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read archive"})
		return
	}
	defer gzReader.Close()

	var events []map[string]interface{}
	if err := json.NewDecoder(gzReader).Decode(&events); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to parse archive"})
		return
	}

	// All of the archive or none of it: a restore that skipped what would not go
	// in reported success for a trail with holes.
	restored := 0
	ctx := c.Request.Context()
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to restore the archive"})
		return
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after the commit
	for _, evt := range events {
		details, _ := json.Marshal(evt["details"])
		tag, err := tx.Exec(ctx,
			`INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome,
			  actor_id, actor_type, actor_ip, target_id, target_type, resource_id,
			  details, session_id, request_id, org_id)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
			 ON CONFLICT (id) DO NOTHING`,
			evt["id"], evt["timestamp"], evt["event_type"], evt["category"], evt["action"], evt["outcome"],
			evt["actor_id"], evt["actor_type"], evt["actor_ip"], evt["target_id"], evt["target_type"], evt["resource_id"],
			details, evt["session_id"], evt["request_id"], org.ID)
		if err != nil {
			s.logger.Error("audit archive not restored", logsafe.String("archive_id", id),
				zap.Int("events", len(events)), zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "An event in the archive could not be restored; nothing was changed"})
			return
		}
		restored += int(tag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		s.logger.Error("audit archive not restored", logsafe.String("archive_id", id), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to restore the archive"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("Restored %d events", restored), "restored_count": restored})
}
