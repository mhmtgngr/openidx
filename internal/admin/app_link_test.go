package admin

import (
	"strings"
	"testing"
)

func TestSafeAppLink(t *testing.T) {
	for link, want := range map[string]bool{
		"": true, "https://app.example.com/x?y=a:b": true, "HTTP://app.example.com": true,
		"app.example.com": true, "app.example.com:8443/x": true, "localhost:3000": true, "/path:1": true,
		"javascript:alert(1)": false, " JavaScript:alert(1)": false, "java\nscript:alert(1)": false,
		"javascript:1/alert(1)": false, "data:text/html,x": false, "https://": false,
	} {
		if got := safeAppLink(link); got != want {
			t.Errorf("safeAppLink(%q) = %v, want %v", link, got, want)
		}
	}
}

func TestTemplatePreview(t *testing.T) {
	data := map[string]string{"Name": "<b>Ada</b>"}
	out, err := renderTemplatePreview(`<p>{{if .Name}}Hi {{.Name}}{{else}}Hi{{end}}</p>`, data)
	if err != nil || out != "<p>Hi &lt;b&gt;Ada&lt;/b&gt;</p>" {
		t.Fatalf("%q, %v", out, err)
	}
	if out, err := renderTemplatePreview("", data); err != nil || out != "" {
		t.Fatalf("empty: %q, %v", out, err)
	}
	for _, body := range []string{
		`{{printf "%1000000000d" 1}}`,
		`{{if .Name}}{{printf "%1000000000d" 1}}{{end}}`,
		`{{define "a"}}{{template "a"}}{{end}}{{template "a"}}`,
		`{{range .}}x{{end}}`,
		`{{.Name | html}}`,
		`{{.Name`,
	} {
		if out, err := renderTemplatePreview(body, data); err == nil {
			t.Errorf("%s was rendered (%d bytes)", body, len(out))
		} else if strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: %v", body, err)
		}
	}
}
