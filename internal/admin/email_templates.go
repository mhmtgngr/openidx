package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/email"
)

// EmailTemplate represents an admin-customizable email template
type EmailTemplate struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Slug      string          `json:"slug"`
	Subject   string          `json:"subject"`
	HTMLBody  string          `json:"html_body"`
	TextBody  string          `json:"text_body"`
	Category  string          `json:"category"`
	Variables json.RawMessage `json:"variables"`
	Enabled   bool            `json:"enabled"`
	UpdatedBy *string         `json:"updated_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// EmailBranding represents organization-level email branding
type EmailBranding struct {
	ID           string    `json:"id"`
	OrgID        *string   `json:"org_id"`
	LogoURL      string    `json:"logo_url"`
	PrimaryColor string    `json:"primary_color"`
	AccentColor  string    `json:"accent_color"`
	HeaderText   string    `json:"header_text"`
	FooterText   string    `json:"footer_text"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// --- Handlers ---

func (s *Service) handleListEmailTemplates(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, ok := requireOrg(c)
	if !ok {
		return
	}

	// The org term. Two functions below, handleGetEmailBranding has resolved
	// the caller's organization since v140 -- the batch where email_branding
	// turned out to be the table actually leaking. The five template handlers
	// above it were never revisited, so every administrator on the
	// installation saw, and could rewrite, one shared set of templates: the
	// subject line and body of the mail the product sends about passwords,
	// invitations and one-time codes.
	if err := s.addMissingEmailTemplates(c.Request.Context(), org.ID); err != nil {
		// The page still shows what there is.
		s.logger.Error("Failed to add the default email templates", zap.Error(err))
	}

	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, name, slug, subject, html_body, COALESCE(text_body, ''),
		        COALESCE(category, 'general'), COALESCE(variables, '[]'), COALESCE(enabled, false),
		        updated_by, created_at, updated_at
		 FROM email_templates WHERE org_id = $1 ORDER BY category, name`, org.ID)
	if err != nil {
		s.logger.Error("Failed to list email templates", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list templates"})
		return
	}
	defer rows.Close()

	var templates []EmailTemplate
	for rows.Next() {
		var t EmailTemplate
		if err := rows.Scan(&t.ID, &t.Name, &t.Slug, &t.Subject, &t.HTMLBody, &t.TextBody,
			&t.Category, &t.Variables, &t.Enabled, &t.UpdatedBy, &t.CreatedAt, &t.UpdatedAt); err != nil {
			// Every nullable column above is COALESCEd now. It was not: text_body,
			// category, variables and enabled are all nullable in v54 and were
			// scanned into plain Go values, and this loop dropped the row without
			// a word -- so a template saved with no plain-text body disappeared
			// from the only list an administrator has. Fourth time this programme
			// has found that shape, and the third time a batch's own test found
			// it. A skip is now a logged fault, not silence.
			s.logger.Warn("skipping unreadable email template row", zap.Error(err))
			continue
		}
		templates = append(templates, t)
	}
	if templates == nil {
		templates = []EmailTemplate{}
	}
	c.JSON(http.StatusOK, gin.H{"data": templates})
}

// addMissingEmailTemplates gives the organization the templates it does not
// have. Migration v129 seeded one organization; every one created later had an
// empty page. A row that holds the default text changes no mail.
func (s *Service) addMissingEmailTemplates(ctx context.Context, orgID string) error {
	for slug, about := range email.StoredTemplates {
		text := email.StoredDefaults[slug]
		if _, err := s.db.Pool.Exec(ctx, `
			INSERT INTO email_templates (org_id, slug, name, category, variables, subject, html_body, text_body, enabled)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, true)
			ON CONFLICT (org_id, slug) DO NOTHING`,
			orgID, slug, about.Name, about.Category, about.Variables, text.Subject, text.HTML, text.Text); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) handleGetEmailTemplate(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	var t EmailTemplate
	err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id, name, slug, subject, html_body, COALESCE(text_body, ''),
		        COALESCE(category, 'general'), COALESCE(variables, '[]'), COALESCE(enabled, false),
		        updated_by, created_at, updated_at
		 FROM email_templates WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(&t.ID, &t.Name, &t.Slug, &t.Subject, &t.HTMLBody, &t.TextBody,
		&t.Category, &t.Variables, &t.Enabled, &t.UpdatedBy, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Template not found"})
		return
	}
	c.JSON(http.StatusOK, t)
}

func (s *Service) handleUpdateEmailTemplate(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	var req struct {
		Subject  *string `json:"subject"`
		HTMLBody *string `json:"html_body"`
		TextBody *string `json:"text_body"`
		Enabled  *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	// The template is checked as it will be stored, so a mistake is found here
	// and not by the person who waits for the mail.
	if req.Subject != nil || req.HTMLBody != nil || req.TextBody != nil {
		var slug string
		var next email.TemplateText
		err := s.db.Pool.QueryRow(c.Request.Context(), `
			SELECT slug, COALESCE($3, subject), COALESCE($4, html_body), COALESCE($5, text_body, '')
			FROM email_templates WHERE id = $1 AND org_id = $2
		`, id, org.ID, req.Subject, req.HTMLBody, req.TextBody).Scan(&slug, &next.Subject, &next.HTML, &next.Text)
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Template not found"})
			return
		}
		if err != nil {
			s.logger.Error("Failed to read email template", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update template"})
			return
		}
		if err := email.CheckTemplate(slug, next); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid template: " + err.Error()})
			return
		}
	}

	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	// Build dynamic update
	sets := []string{"updated_at = NOW()"}
	args := []interface{}{}
	argIdx := 1

	if req.Subject != nil {
		sets = append(sets, fmt.Sprintf("subject = $%d", argIdx))
		args = append(args, *req.Subject)
		argIdx++
	}
	if req.HTMLBody != nil {
		sets = append(sets, fmt.Sprintf("html_body = $%d", argIdx))
		args = append(args, *req.HTMLBody)
		argIdx++
	}
	if req.TextBody != nil {
		sets = append(sets, fmt.Sprintf("text_body = $%d", argIdx))
		args = append(args, *req.TextBody)
		argIdx++
	}
	if req.Enabled != nil {
		sets = append(sets, fmt.Sprintf("enabled = $%d", argIdx))
		args = append(args, *req.Enabled)
		argIdx++
	}

	if userIDStr != "" {
		sets = append(sets, fmt.Sprintf("updated_by = $%d", argIdx))
		args = append(args, userIDStr)
		argIdx++
	}

	args = append(args, id, org.ID)
	// SECURITY: Column names in 'sets' are hardcoded string literals from the if-blocks above,
	// not user input. This is safe from SQL injection.
	query := fmt.Sprintf("UPDATE email_templates SET %s WHERE id = $%d AND org_id = $%d",
		strings.Join(sets, ", "), argIdx, argIdx+1)

	tag, err := s.db.Pool.Exec(c.Request.Context(), query, args...)
	if err != nil {
		s.logger.Error("Failed to update email template", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update template"})
		return
	}
	if tag.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Template not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Template updated"})
}

func (s *Service) handlePreviewEmailTemplate(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	var htmlBody string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		"SELECT html_body FROM email_templates WHERE id = $1 AND org_id = $2", id, org.ID).Scan(&htmlBody)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Template not found"})
		return
	}

	// Sample data for preview. The links are on a reserved name that never
	// resolves (RFC 6761): they are examples, and they used to point at a
	// domain the project does not own, one click from an administrator.
	sampleData := map[string]string{
		"Name":             "John",
		"OrganizationName": "Example Ltd",
		"MagicLink":        "https://app.example.invalid/magic?token=sample",
		"LoginLink":        "https://app.example.invalid/login",
		"EnrollLink":       "https://app.example.invalid/enroll",
		"ExpiryHours":      "24",
		"FirstName":        "John",
		"LastName":         "Doe",
		"Username":         "jdoe",
		"Email":            "jdoe@example.com",
		"LoginURL":         "https://app.example.invalid/login",
		"ResetLink":        "https://app.example.invalid/reset?token=sample",
		"VerifyLink":       "https://app.example.invalid/verify?token=sample",
		"InviteLink":       "https://app.example.invalid/invite?token=sample",
		"InviterName":      "Admin User",
		"ExpiryDate":       time.Now().Add(72 * time.Hour).Format("January 2, 2006"),
		"ExpiryMinutes":    "15",
		"OTPCode":          "123456",
	}

	html, err := email.RenderHTML(htmlBody, sampleData)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid template", "details": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"html": html})
}

func (s *Service) handleResetEmailTemplate(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	org, ok := requireOrg(c)
	if !ok {
		return
	}

	id := c.Param("id")
	var slug string
	err := s.db.Pool.QueryRow(c.Request.Context(),
		"SELECT slug FROM email_templates WHERE id = $1 AND org_id = $2", id, org.ID).Scan(&slug)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Template not found"})
		return
	}

	def, ok := email.StoredDefaults[slug]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No default available for this template"})
		return
	}

	_, err = s.db.Pool.Exec(c.Request.Context(),
		"UPDATE email_templates SET subject = $1, html_body = $2, text_body = $3, enabled = true, updated_by = NULL, updated_at = NOW() WHERE id = $4 AND org_id = $5",
		def.Subject, def.HTML, def.Text, id, org.ID)
	if err != nil {
		s.logger.Error("Failed to reset email template", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reset template"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Template reset to default"})
}

func (s *Service) handleGetEmailBranding(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	// Branding is one row per tenant. This used to be `ORDER BY created_at
	// LIMIT 1` with no org predicate at all, so every tenant was shown the
	// oldest tenant's branding.
	var b EmailBranding
	err = s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT id, org_id, COALESCE(logo_url, ''), COALESCE(primary_color, ''), COALESCE(accent_color, ''),
		        COALESCE(header_text, ''), COALESCE(footer_text, ''), created_at, updated_at
		 FROM email_branding WHERE org_id = $1`, org.ID,
	).Scan(&b.ID, &b.OrgID, &b.LogoURL, &b.PrimaryColor, &b.AccentColor, &b.HeaderText, &b.FooterText, &b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.logger.Error("Failed to read email branding", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read branding"})
			return
		}
		// Nobody has branded the mails: the look they have.
		d := email.DefaultBranding
		c.JSON(http.StatusOK, EmailBranding{
			PrimaryColor: d.PrimaryColor,
			AccentColor:  d.AccentColor,
			HeaderText:   d.HeaderText,
			FooterText:   d.FooterText,
		})
		return
	}
	c.JSON(http.StatusOK, b)
}

func (s *Service) handleUpdateEmailBranding(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}

	var req struct {
		LogoURL      string `json:"logo_url"`
		PrimaryColor string `json:"primary_color"`
		AccentColor  string `json:"accent_color"`
		HeaderText   string `json:"header_text"`
		FooterText   string `json:"footer_text"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	if err := (email.Branding{LogoURL: req.LogoURL, PrimaryColor: req.PrimaryColor, AccentColor: req.AccentColor}).Check(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "organization context required"})
		return
	}

	// The org used to come from `(SELECT id FROM organizations LIMIT 1)`, so
	// every tenant's save overwrote the oldest tenant's branding row. v140's
	// RLS policy would now refuse that write outright.
	_, err = s.db.Pool.Exec(c.Request.Context(),
		`INSERT INTO email_branding (org_id, logo_url, primary_color, accent_color, header_text, footer_text)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (org_id) DO UPDATE SET
		   logo_url = EXCLUDED.logo_url, primary_color = EXCLUDED.primary_color,
		   accent_color = EXCLUDED.accent_color, header_text = EXCLUDED.header_text,
		   footer_text = EXCLUDED.footer_text, updated_at = NOW()`,
		org.ID, req.LogoURL, req.PrimaryColor, req.AccentColor, req.HeaderText, req.FooterText)
	if err != nil {
		s.logger.Error("Failed to update email branding", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update branding"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Branding updated"})
}
