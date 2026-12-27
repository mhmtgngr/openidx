package email

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
	"unicode"

	"github.com/openidx/openidx/internal/common/database"
	"go.uber.org/zap"
)

// Service handles sending emails via SMTP with template rendering and async queue support.
type Service struct {
	host      string
	port      int
	username  string
	password  string
	from      string
	redis     *database.RedisClient
	logger    *zap.Logger
	templates *template.Template
	store     TemplateStore
}

// EmailMessage represents an email to be sent, used for async queue serialization.
type EmailMessage struct {
	To           string                 `json:"to"`
	Subject      string                 `json:"subject"`
	TemplateName string                 `json:"template_name"`
	Data         map[string]interface{} `json:"data"`

	// Custom is the organization's own text, already filled in. The mail is
	// queued with it because the queue's reader has no organization.
	Custom *TemplateText `json:"custom,omitempty"`

	// Brand is the organization's look, for the same reason. A mail queued by
	// an older release has none and gets the default.
	Brand *Branding `json:"brand,omitempty"`
}

// NewService creates a new email service with the given SMTP configuration.
func NewService(host string, port int, username, password, from string, redis *database.RedisClient, logger *zap.Logger) *Service {
	tmpl := template.Must(template.ParseFS(templateFS, "templates/*.html"))

	return &Service{
		host:      host,
		port:      port,
		username:  username,
		password:  password,
		from:      from,
		redis:     redis,
		logger:    logger,
		templates: tmpl,
	}
}

// Send renders the named template with the given data and sends an HTML email synchronously.
func (s *Service) Send(ctx context.Context, to, subject, templateName string, data map[string]interface{}) error {
	return s.sendBuiltIn(to, subject, templateName, s.branding(ctx), data)
}

func (s *Service) sendBuiltIn(to, subject, templateName string, brand Branding, data map[string]interface{}) error {
	html, err := s.renderBuiltIn(templateName, brand, data)
	if err != nil {
		return err
	}
	return s.deliver(to, TemplateText{Subject: subject, HTML: html})
}

func (s *Service) renderBuiltIn(templateName string, brand Branding, data map[string]interface{}) (string, error) {
	branded := map[string]interface{}{"Brand": brand}
	for k, v := range data {
		branded[k] = v
	}
	var body bytes.Buffer
	if err := s.templates.ExecuteTemplate(&body, templateName+".html", branded); err != nil {
		return "", fmt.Errorf("failed to render template %s: %w", templateName, err)
	}
	return body.String(), nil
}

func (s *Service) deliver(to string, text TemplateText) error {
	msg, err := composeMessage(s.from, to, text)
	if err != nil {
		return err
	}

	addr := fmt.Sprintf("%s:%d", s.host, s.port)

	var auth smtp.Auth
	if s.username != "" {
		auth = smtp.PlainAuth("", s.username, s.password, s.host)
	}

	if err := smtp.SendMail(addr, auth, s.from, []string{to}, msg); err != nil {
		return fmt.Errorf("failed to send email to %s: %w", to, err)
	}

	s.logger.Info("email sent", zap.String("to", to), zap.String("subject", text.Subject))
	return nil
}

// composeMessage writes the mail. A line break in an address is refused and
// one in the subject becomes a space, because either would start a header.
func composeMessage(from, to string, text TemplateText) ([]byte, error) {
	if strings.ContainsAny(from+to, "\r\n") {
		return nil, fmt.Errorf("an email address contains a line break")
	}
	subject := strings.Join(strings.FieldsFunc(text.Subject, unicode.IsControl), " ")
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n",
		from, to, mime.QEncoding.Encode("UTF-8", subject))
	if text.Text == "" {
		fmt.Fprintf(&msg, "Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n%s", text.HTML)
		return msg.Bytes(), nil
	}
	parts := multipart.NewWriter(&msg)
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", parts.Boundary())
	for _, p := range []struct{ kind, body string }{{"text/plain", text.Text}, {"text/html", text.HTML}} {
		w, err := parts.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {p.kind + "; charset=\"UTF-8\""},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		q := quotedprintable.NewWriter(w)
		if _, err := q.Write([]byte(p.body)); err != nil {
			return nil, err
		}
		if err := q.Close(); err != nil {
			return nil, err
		}
	}
	if err := parts.Close(); err != nil {
		return nil, err
	}
	return msg.Bytes(), nil
}

// SendAsync enqueues an email message for asynchronous delivery via the Redis queue.
func (s *Service) SendAsync(ctx context.Context, to, subject, templateName string, data map[string]interface{}) error {
	msg := EmailMessage{
		To:           to,
		Subject:      subject,
		TemplateName: templateName,
		Data:         data,
		Custom:       s.customText(ctx, templateName, data),
	}
	if msg.Custom == nil {
		brand := s.branding(ctx)
		msg.Brand = &brand
	}

	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal email message: %w", err)
	}

	if err := s.redis.Client.LPush(ctx, "email:queue", payload).Err(); err != nil {
		return fmt.Errorf("failed to enqueue email: %w", err)
	}

	s.logger.Info("email enqueued", zap.String("to", to), zap.String("subject", subject))
	return nil
}

// ProcessQueue continuously processes the email queue, sending emails as they arrive.
// It blocks indefinitely and should be run in a goroutine.
func (s *Service) ProcessQueue(ctx context.Context) {
	s.logger.Info("email queue processor started")

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("email queue processor stopped")
			return
		default:
		}

		result, err := s.redis.Client.BRPop(ctx, 5*time.Second, "email:queue").Result()
		if err != nil {
			if err.Error() != "redis: nil" && ctx.Err() == nil {
				s.logger.Error("failed to dequeue email", zap.Error(err))
			}
			time.Sleep(1 * time.Second)
			continue
		}

		if len(result) < 2 {
			continue
		}

		var msg EmailMessage
		if err := json.Unmarshal([]byte(result[1]), &msg); err != nil {
			s.logger.Error("failed to unmarshal email message", zap.Error(err))
			continue
		}

		var sendErr error
		if msg.Custom != nil {
			sendErr = s.deliver(msg.To, *msg.Custom)
		} else {
			brand := DefaultBranding
			if msg.Brand != nil {
				brand = *msg.Brand
			}
			sendErr = s.sendBuiltIn(msg.To, msg.Subject, msg.TemplateName, brand, msg.Data)
		}
		if err := sendErr; err != nil {
			s.logger.Error("failed to send queued email",
				zap.String("to", msg.To),
				zap.String("subject", msg.Subject),
				zap.Error(err),
			)
			continue
		}
	}
}

// SendVerificationEmail sends an email verification link to the user.
func (s *Service) SendVerificationEmail(ctx context.Context, to, userName, token, baseURL string) error {
	return s.SendAsync(ctx, to, "Verify your email", "verification", map[string]interface{}{
		"ExpiryHours": 24,
		"Name":        userName,
		"Token":       token,
		"URL":         baseURL + "/verify-email?token=" + token,
	})
}

// SendInvitationEmail sends an invitation email on behalf of the inviter.
func (s *Service) SendInvitationEmail(ctx context.Context, to, inviterName, token, baseURL string) error {
	return s.SendAsync(ctx, to, "You've been invited to OpenIDX", "invitation", map[string]interface{}{
		"ExpiryDate":  time.Now().AddDate(0, 0, 7).UTC().Format("2006-01-02"),
		"InviterName": inviterName,
		"Token":       token,
		"URL":         baseURL + "/accept-invite?token=" + token,
	})
}

// SendPasswordResetEmail sends a password reset link to the user.
func (s *Service) SendPasswordResetEmail(ctx context.Context, to, userName, token, baseURL string, validFor time.Duration) error {
	return s.SendAsync(ctx, to, "Reset your password", "password-reset", map[string]interface{}{
		"ExpiryMinutes": int(validFor.Minutes()),
		"Name":          userName,
		"Token":         token,
		"URL":           baseURL + "/reset-password?token=" + token,
	})
}

// SendWelcomeEmail sends a welcome email to a new user. Its button signs in at
// baseURL, the install's own public URL, as the other mails' links do; with
// no baseURL the mail carries no link. It used to link every recipient to a
// docs page on a domain the project does not own.
func (s *Service) SendWelcomeEmail(ctx context.Context, to, userName, baseURL string) error {
	data := map[string]interface{}{"Name": userName}
	if baseURL != "" {
		data["URL"] = strings.TrimRight(baseURL, "/") + "/login"
	}
	return s.SendAsync(ctx, to, "Welcome to OpenIDX", "welcome", data)
}

// generateToken generates a cryptographically random 32-byte hex-encoded token.
func generateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("failed to generate random token: %v", err))
	}
	return hex.EncodeToString(b)
}
