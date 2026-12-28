package email

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

type brandRow struct {
	b   Branding
	err error
}

func (r brandRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, v := range []string{r.b.LogoURL, r.b.PrimaryColor, r.b.AccentColor, r.b.HeaderText, r.b.FooterText} {
		*dest[i].(*string) = v
	}
	return nil
}

type brandStore struct{ row brandRow }

func (s brandStore) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	if args[len(args)-1] != "org-1" {
		return brandRow{err: pgx.ErrNoRows}
	}
	return s.row
}

func brandingFor(org string, row brandRow) Branding {
	s := NewService("", 0, "", "", "noreply@example.com", nil, zap.NewNop())
	s.SetTemplateStore(brandStore{row})
	return s.branding(orgctx.With(context.Background(), orgctx.Org{ID: org}))
}

var ownLook = Branding{LogoURL: "https://cdn.example.com/logo.png", PrimaryColor: "#112233",
	AccentColor: "#445566", HeaderText: "Example & Co", FooterText: "Example Ltd <legal>"}

func TestEveryBuiltInMailCarriesTheOrganizationsLook(t *testing.T) {
	s := NewService("", 0, "", "", "noreply@example.com", nil, zap.NewNop())
	for _, tmpl := range s.templates.Templates() {
		name, ok := strings.CutSuffix(tmpl.Name(), ".html")
		if !ok {
			continue
		}
		data := map[string]interface{}{"Name": "Ada", "URL": "https://idx.example.com/x", "Code": "123456"}
		html, err := s.renderBuiltIn(name, brandingFor("org-1", brandRow{b: ownLook}), data)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`src="https://cdn.example.com/logo.png"`, "background-color:#112233", "#445566", "Example &amp; Co", "Example Ltd &lt;legal&gt;"} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: no %q in the mail", name, want)
			}
		}
		if strings.Contains(html, "ZgotmplZ") {
			t.Errorf("%s: a branding value was refused by the template", name)
		}

		// Another organization's mail does not.
		html, err = s.renderBuiltIn(name, brandingFor("org-2", brandRow{b: ownLook}), data)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html, ">OpenIDX</h1>") || !strings.Contains(html, "background-color:#1a56db") ||
			!strings.Contains(html, "© OpenIDX. All rights reserved.") {
			t.Errorf("%s: an unbranded mail lost its look", name)
		}
	}
}

func TestUnusableBrandingSendsTheDefaultLook(t *testing.T) {
	for name, row := range map[string]brandRow{
		"a colour that is CSS":  {b: Branding{PrimaryColor: "red;background:url(x)"}},
		"a logo over HTTP":      {b: Branding{LogoURL: "http://example.com/logo.png"}},
		"a logo that is a link": {b: Branding{LogoURL: "javascript:alert(1)"}},
		"the database is down":  {err: errors.New("no connection")},
	} {
		if got := brandingFor("org-1", row); got != DefaultBranding {
			t.Errorf("%s: sent with %+v", name, got)
		}
	}
	if got := brandingFor("org-1", brandRow{b: Branding{HeaderText: "Example"}}); got.HeaderText != "Example" || got.PrimaryColor != DefaultBranding.PrimaryColor {
		t.Errorf("an empty field did not get its default: %+v", got)
	}
}
