package email

import (
	"context"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io"
	"strings"
	texttemplate "text/template"
	"text/template/parse"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// An organization can edit its mails on the console's Email Templates page.
// The service sends the edited text when there is one, and its own template
// otherwise.

// TemplateStore reads the edited templates. *pgxpool.Pool is one.
type TemplateStore interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SetTemplateStore makes the service send an organization's edited templates.
func (s *Service) SetTemplateStore(store TemplateStore) { s.store = store }

// storedSlugs maps this package's template names to the slugs of the page. A
// template that is not here cannot be edited.
var storedSlugs = map[string]string{
	"invitation":     "user-invite",
	"magic-link":     "magic-link",
	"password-reset": "password-reset",
	"verification":   "email-verification",
	"welcome":        "welcome",
}

// linkVariables name the link a mail exists to carry.
var linkVariables = map[string][]string{
	"user-invite":        {"InviteLink", "URL"},
	"magic-link":         {"MagicLink", "MagicLinkURL"},
	"password-reset":     {"ResetLink", "URL"},
	"email-verification": {"VerifyLink", "URL"},
	"welcome":            {"LoginLink", "LoginURL", "URL"},
}

// variables adds to data the names the page documents, which are not the ones
// the built-in templates use.
func variables(slug, organization string, data map[string]interface{}) map[string]string {
	out := map[string]string{"OrganizationName": organization}
	for k, v := range data {
		// The bare token is not for a template: it belongs in the link.
		if k != "Token" {
			out[k] = fmt.Sprint(v)
		}
	}
	link := out["URL"]
	if link == "" {
		link = out["MagicLinkURL"]
	}
	for _, name := range linkVariables[slug] {
		out[name] = link
	}
	out["FirstName"] = out["Name"]
	return out
}

// customText returns the organization's edited template for name, filled in, or
// nil when there is none that can be sent. It never fails a mail: the built-in
// template is always there.
func (s *Service) customText(ctx context.Context, name string, data map[string]interface{}) *TemplateText {
	slug, editable := storedSlugs[name]
	if s.store == nil || !editable {
		return nil
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil
	}
	var stored TemplateText
	var organization string
	err = s.store.QueryRow(ctx, `
		SELECT t.subject, t.html_body, COALESCE(t.text_body, ''), o.name
		FROM email_templates t JOIN organizations o ON o.id = t.org_id
		WHERE t.slug = $1 AND t.org_id = $2 AND t.enabled
	`, slug, org.ID).Scan(&stored.Subject, &stored.HTML, &stored.Text, &organization)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		s.logger.Warn("an edited email template could not be read; sending the built-in one", zap.String("template", slug), zap.Error(err))
		return nil
	}
	if stored == StoredDefaults[slug] {
		return nil
	}
	if err := CheckTemplate(slug, stored); err != nil {
		s.logger.Warn("an edited email template cannot be sent; sending the built-in one", zap.String("template", slug), zap.Error(err))
		return nil
	}
	text, err := renderText(stored, variables(slug, organization, data))
	if err != nil {
		s.logger.Warn("an edited email template cannot be filled in; sending the built-in one", zap.String("template", slug), zap.Error(err))
		return nil
	}
	return &text
}

// CheckTemplate reports why t cannot be sent as the template slug.
func CheckTemplate(slug string, t TemplateText) error {
	const link = "https://link.example.invalid/check"
	out, err := renderText(t, variables(slug, "Example", map[string]interface{}{"URL": link}))
	if err != nil {
		return err
	}
	if strings.TrimSpace(out.Subject) == "" {
		return errors.New("the subject is empty")
	}
	names, known := linkVariables[slug]
	if !known {
		return nil
	}
	if !strings.Contains(out.HTML, link) || (t.Text != "" && !strings.Contains(out.Text, link)) {
		return fmt.Errorf("the mail does not contain its link: add {{.%s}} to the body", names[0])
	}
	return nil
}

func renderText(t TemplateText, data map[string]string) (out TemplateText, err error) {
	if out.Subject, err = renderPlain(t.Subject, data); err != nil {
		return out, fmt.Errorf("subject: %w", err)
	}
	if out.HTML, err = RenderHTML(t.HTML, data); err != nil {
		return out, fmt.Errorf("HTML body: %w", err)
	}
	if out.Text, err = renderPlain(t.Text, data); err != nil {
		return out, fmt.Errorf("text body: %w", err)
	}
	return out, nil
}

// RenderHTML fills an administrator's HTML template. The template language can
// call functions and call itself: one line of it can ask for gigabytes. A mail
// needs a variable ({{.Name}}) and a condition on one ({{if .Name}}); the rest
// is refused.
func RenderHTML(body string, data map[string]string) (string, error) {
	tmpl, err := htmltemplate.New("mail").Parse(body)
	if err != nil {
		return "", err
	}
	if len(tmpl.Templates()) > 1 {
		return "", errTemplateDefines
	}
	return render(tmpl.Tree, data, tmpl.Execute)
}

func renderPlain(body string, data map[string]string) (string, error) {
	tmpl, err := texttemplate.New("mail").Parse(body)
	if err != nil {
		return "", err
	}
	if len(tmpl.Templates()) > 1 {
		return "", errTemplateDefines
	}
	return render(tmpl.Tree, data, tmpl.Option("missingkey=zero").Execute)
}

var errTemplateDefines = errors.New("a template cannot define another")

func render(tree *parse.Tree, data map[string]string, execute func(io.Writer, any) error) (string, error) {
	if tree == nil {
		return "", nil
	}
	if err := allowedNodes(tree.Root); err != nil {
		return "", err
	}
	var out strings.Builder
	if err := execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

func allowedNodes(list *parse.ListNode) error {
	if list == nil {
		return nil
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.TextNode, *parse.CommentNode:
		case *parse.ActionNode:
			if err := allowedVariable(n.Pipe); err != nil {
				return err
			}
		case *parse.IfNode:
			if err := allowedVariable(n.Pipe); err != nil {
				return err
			}
			if err := allowedNodes(n.List); err != nil {
				return err
			}
			if err := allowedNodes(n.ElseList); err != nil {
				return err
			}
		default:
			return fmt.Errorf("only variables such as {{.Name}} and {{if .Name}} are allowed, not %s", node)
		}
	}
	return nil
}

func allowedVariable(p *parse.PipeNode) error {
	if len(p.Decl) == 0 && len(p.Cmds) == 1 && len(p.Cmds[0].Args) == 1 {
		if f, ok := p.Cmds[0].Args[0].(*parse.FieldNode); ok && len(f.Ident) == 1 {
			return nil
		}
	}
	return fmt.Errorf("only variables such as {{.Name}} and {{if .Name}} are allowed, not {{%s}}", p)
}
