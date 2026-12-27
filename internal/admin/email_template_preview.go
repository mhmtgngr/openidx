package admin

import (
	"fmt"
	"html/template"
	"strings"
	"text/template/parse"
)

// renderTemplatePreview fills an email template with sample data. The text is
// an administrator's, and the template language can call functions and call
// itself: one line of it can ask for gigabytes. A preview takes what an email
// needs, a variable ({{.Name}}) and a condition on one ({{if .Name}}), and
// refuses the rest.
func renderTemplatePreview(body string, data map[string]string) (string, error) {
	tmpl, err := template.New("preview").Parse(body)
	if err != nil {
		return "", err
	}
	for _, t := range tmpl.Templates() {
		if t.Name() != "preview" {
			return "", fmt.Errorf("a template cannot define another")
		}
	}
	if tmpl.Tree == nil {
		return "", nil
	}
	if err := previewNodes(tmpl.Tree.Root); err != nil {
		return "", err
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

func previewNodes(list *parse.ListNode) error {
	if list == nil {
		return nil
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.TextNode, *parse.CommentNode:
		case *parse.ActionNode:
			if err := previewVariable(n.Pipe); err != nil {
				return err
			}
		case *parse.IfNode:
			if err := previewVariable(n.Pipe); err != nil {
				return err
			}
			if err := previewNodes(n.List); err != nil {
				return err
			}
			if err := previewNodes(n.ElseList); err != nil {
				return err
			}
		default:
			return fmt.Errorf("only variables such as {{.Name}} and {{if .Name}} are allowed, not %s", node)
		}
	}
	return nil
}

func previewVariable(p *parse.PipeNode) error {
	if len(p.Decl) == 0 && len(p.Cmds) == 1 && len(p.Cmds[0].Args) == 1 {
		if f, ok := p.Cmds[0].Args[0].(*parse.FieldNode); ok && len(f.Ident) == 1 {
			return nil
		}
	}
	return fmt.Errorf("only variables such as {{.Name}} and {{if .Name}} are allowed, not {{%s}}", p)
}
