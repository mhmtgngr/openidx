package email

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// Branding is how an organization's built-in mails look. A template an
// administrator has edited carries its own look.
type Branding struct {
	LogoURL      string `json:"logo_url"`
	PrimaryColor string `json:"primary_color"` // the band at the top
	AccentColor  string `json:"accent_color"`  // buttons, links and codes
	HeaderText   string `json:"header_text"`
	FooterText   string `json:"footer_text"`
}

// DefaultBranding is the look of a mail nobody has branded.
var DefaultBranding = Branding{
	PrimaryColor: "#1a56db",
	AccentColor:  "#1a56db",
	HeaderText:   "OpenIDX",
	FooterText:   "© OpenIDX. All rights reserved.",
}

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// WithDefaults fills in what is empty.
func (b Branding) WithDefaults() Branding {
	for _, f := range []struct {
		value *string
		def   string
	}{
		{&b.PrimaryColor, DefaultBranding.PrimaryColor},
		{&b.AccentColor, DefaultBranding.AccentColor},
		{&b.HeaderText, DefaultBranding.HeaderText},
		{&b.FooterText, DefaultBranding.FooterText},
	} {
		if *f.value == "" {
			*f.value = f.def
		}
	}
	return b
}

// Check reports why b cannot be used in a mail. An empty value is fine: the
// default is used.
func (b Branding) Check() error {
	for name, color := range map[string]string{"primary color": b.PrimaryColor, "accent color": b.AccentColor} {
		if color != "" && !hexColor.MatchString(color) {
			return fmt.Errorf("the %s must look like #1a56db", name)
		}
	}
	if b.LogoURL != "" {
		if u, err := url.Parse(b.LogoURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("the logo URL must start with https://")
		}
	}
	return nil
}

// branding returns the organization's look. It never fails a mail.
func (s *Service) branding(ctx context.Context) Branding {
	if s.store == nil {
		return DefaultBranding
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return DefaultBranding
	}
	var b Branding
	err = s.store.QueryRow(ctx, `
		SELECT COALESCE(logo_url, ''), COALESCE(primary_color, ''), COALESCE(accent_color, ''),
		       COALESCE(header_text, ''), COALESCE(footer_text, '')
		FROM email_branding WHERE org_id = $1
	`, org.ID).Scan(&b.LogoURL, &b.PrimaryColor, &b.AccentColor, &b.HeaderText, &b.FooterText)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultBranding
	}
	if err == nil {
		err = b.Check()
	}
	if err != nil {
		s.logger.Warn("the organization's email branding cannot be used; sending the default look", zap.Error(err))
		return DefaultBranding
	}
	return b.WithDefaults()
}
