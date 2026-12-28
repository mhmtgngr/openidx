package email

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
)

func TestAnEditedTemplateTakesVariablesOnly(t *testing.T) {
	data := map[string]string{"Name": "<b>Ada</b>"}
	out, err := RenderHTML(`<p>{{if .Name}}Hi {{.Name}}{{else}}Hi{{end}}</p>`, data)
	if err != nil || out != "<p>Hi &lt;b&gt;Ada&lt;/b&gt;</p>" {
		t.Fatalf("%q, %v", out, err)
	}
	if out, err := RenderHTML("", data); err != nil || out != "" {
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
		if out, err := RenderHTML(body, data); err == nil {
			t.Errorf("%s was rendered (%d bytes)", body, len(out))
		} else if strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

type storedRow struct {
	text TemplateText
	err  error
}

func (r storedRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, v := range []string{r.text.Subject, r.text.HTML, r.text.Text, "Example Ltd"} {
		*dest[i].(*string) = v
	}
	return nil
}

type fakeStore struct{ row storedRow }

func (f fakeStore) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "email_branding") {
		return storedRow{err: pgx.ErrNoRows}
	}
	if args[0] != "password-reset" || args[1] != "org-1" {
		return storedRow{err: pgx.ErrNoRows}
	}
	return f.row
}

// queued sends a password reset and returns what the queue holds.
func queued(t *testing.T, row storedRow) EmailMessage {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer rdb.Close()
	s := NewService("", 0, "", "", "noreply@example.com", &database.RedisClient{Client: rdb}, zap.NewNop())
	s.SetTemplateStore(fakeStore{row})
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: "org-1"})
	if err := s.SendPasswordResetEmail(ctx, "a@example.com", "<Ada>", "tok", "https://idx.example.com", time.Hour); err != nil {
		t.Fatal(err)
	}
	raw, err := rdb.RPop(ctx, "email:queue").Result()
	if err != nil {
		t.Fatal(err)
	}
	var msg EmailMessage
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestAnEditedTemplateIsSent(t *testing.T) {
	msg := queued(t, storedRow{text: TemplateText{
		Subject: "{{.OrganizationName}}: parola",
		HTML:    `<p>{{.FirstName}} <a href="{{.ResetLink}}">x</a> {{.ExpiryMinutes}} [{{.Token}}]</p>`,
		Text:    "{{.Name}} {{.ResetLink}}",
	}})
	if msg.Custom == nil {
		t.Fatal("the edited template was not used")
	}
	want := TemplateText{
		Subject: "Example Ltd: parola",
		HTML:    `<p>&lt;Ada&gt; <a href="https://idx.example.com/reset-password?token=tok">x</a> 60 []</p>`,
		Text:    "<Ada> https://idx.example.com/reset-password?token=tok",
	}
	if *msg.Custom != want {
		t.Fatalf("got  %+v\nwant %+v", *msg.Custom, want)
	}
}

func TestTheBuiltInTemplateIsSentOtherwise(t *testing.T) {
	const link = `<a href="{{.ResetLink}}">x</a>`
	for name, row := range map[string]storedRow{
		"no row or disabled": {err: pgx.ErrNoRows},
		"unreadable":         {err: io.ErrUnexpectedEOF},
		"never edited":       {text: StoredDefaults["password-reset"]},
		"no link":            {text: TemplateText{Subject: "s", HTML: "<p>hello</p>"}},
		"no link in text":    {text: TemplateText{Subject: "s", HTML: link, Text: "hello"}},
		"no subject":         {text: TemplateText{Subject: " ", HTML: link}},
		"a function":         {text: TemplateText{Subject: `{{printf "%9d" 1}}`, HTML: link}},
	} {
		if msg := queued(t, row); msg.Custom != nil {
			t.Errorf("%s: sent %+v", name, *msg.Custom)
		}
	}
}

func TestTheStoredDefaultsCanBeSent(t *testing.T) {
	for slug, text := range StoredDefaults {
		if err := CheckTemplate(slug, text); err != nil {
			t.Errorf("%s: %v", slug, err)
		}
	}
	for name, slug := range storedSlugs {
		if _, ok := StoredDefaults[slug]; !ok || len(linkVariables[slug]) == 0 {
			t.Errorf("%s has no default or no link", name)
		}
	}
}

func TestComposeMessage(t *testing.T) {
	raw, err := composeMessage("n@example.com", "a@example.com", TemplateText{
		Subject: "Şifre\r\nBcc: x@example.com", HTML: "<p>ğ</p>", Text: "düz\n.\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subject != "Şifre Bcc: x@example.com" || m.Header.Get("Bcc") != "" {
		t.Fatalf("subject %q, Bcc %q, %v", subject, m.Header.Get("Bcc"), err)
	}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/alternative" {
		t.Fatalf("%q, %v", kind, err)
	}
	parts := multipart.NewReader(m.Body, params["boundary"])
	for _, want := range []string{"düz\r\n.\r\n", "<p>ğ</p>"} {
		p, err := parts.NextRawPart()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(p))
		if err != nil || string(body) != want {
			t.Fatalf("part %q, want %q, %v", body, want, err)
		}
	}
	if _, err := composeMessage("n@example.com", "a@example.com\r\nBcc: x@example.com", TemplateText{}); err == nil {
		t.Fatal("a line break in the address was accepted")
	}
}
