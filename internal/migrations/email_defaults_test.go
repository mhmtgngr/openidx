package migrations

import (
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/email"
)

// A template row counts as edited when it differs from email.StoredDefaults, so
// those must be the texts v129 seeded.
func TestStoredEmailDefaultsAreTheSeededOnes(t *testing.T) {
	for slug, text := range email.StoredDefaults {
		about := email.StoredTemplates[slug]
		for _, want := range []string{slug, text.Subject, text.HTML, text.Text, about.Name, about.Category, about.Variables} {
			if !strings.Contains(seedEmailTemplatesUp, "'"+strings.ReplaceAll(want, "'", "''")+"'") {
				t.Errorf("%s: v129 does not seed %.60q", slug, want)
			}
		}
	}
}
