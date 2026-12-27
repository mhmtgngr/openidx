package email

// TemplateText is one editable mail: a subject, an HTML body and a plain-text
// body.
type TemplateText struct{ Subject, HTML, Text string }

// StoredDefaults are the texts migration v129 seeds, by slug. Reset puts them
// back, and a row that still holds them counts as not edited. A test in
// internal/migrations holds the two together.
var StoredDefaults = map[string]TemplateText{
	"magic-link": {
		Subject: `Your OpenIDX sign-in link`,
		HTML:    `<p>Hello {{.Name}},</p><p>Click the button below to sign in to OpenIDX. This link expires in {{.ExpiryMinutes}} minutes.</p><p><a href="{{.MagicLink}}">Sign in to OpenIDX</a></p><p>If you did not request this, you can safely ignore this email.</p>`,
		Text: `Hello {{.Name}},

Use this link to sign in to OpenIDX (expires in {{.ExpiryMinutes}} minutes):
{{.MagicLink}}

If you did not request this, you can safely ignore this email.`,
	},
	"user-invite": {
		Subject: `You have been invited to {{.OrganizationName}} on OpenIDX`,
		HTML:    `<p>Hello,</p><p>{{.InviterName}} has invited you to join <strong>{{.OrganizationName}}</strong> on OpenIDX.</p><p><a href="{{.InviteLink}}">Accept your invitation</a></p><p>This invitation expires on {{.ExpiryDate}}.</p>`,
		Text: `Hello,

{{.InviterName}} has invited you to join {{.OrganizationName}} on OpenIDX.

Accept your invitation: {{.InviteLink}}

This invitation expires on {{.ExpiryDate}}.`,
	},
	"password-reset": {
		Subject: `Reset your OpenIDX password`,
		HTML:    `<p>Hello {{.Name}},</p><p>We received a request to reset your OpenIDX password. Click below to choose a new one. This link expires in {{.ExpiryMinutes}} minutes.</p><p><a href="{{.ResetLink}}">Reset password</a></p><p>If you did not request this, no action is needed and your password will remain unchanged.</p>`,
		Text: `Hello {{.Name}},

We received a request to reset your OpenIDX password (link expires in {{.ExpiryMinutes}} minutes):
{{.ResetLink}}

If you did not request this, no action is needed.`,
	},
	"email-verification": {
		Subject: `Verify your OpenIDX email address`,
		HTML:    `<p>Hello {{.Name}},</p><p>Please confirm your email address to finish setting up your OpenIDX account.</p><p><a href="{{.VerifyLink}}">Verify email address</a></p><p>This link expires in {{.ExpiryHours}} hours.</p>`,
		Text: `Hello {{.Name}},

Please confirm your email address to finish setting up your OpenIDX account:
{{.VerifyLink}}

This link expires in {{.ExpiryHours}} hours.`,
	},
	"mfa-enrollment": {
		Subject: `Secure your OpenIDX account with multi-factor authentication`,
		HTML:    `<p>Hello {{.Name}},</p><p>Your organization requires multi-factor authentication. Enroll a second factor to keep access to your account.</p><p><a href="{{.EnrollLink}}">Set up MFA</a></p>`,
		Text: `Hello {{.Name}},

Your organization requires multi-factor authentication. Set up a second factor here:
{{.EnrollLink}}`,
	},
	"welcome": {
		Subject: `Welcome to {{.OrganizationName}} on OpenIDX`,
		HTML:    `<p>Hello {{.Name}},</p><p>Welcome to <strong>{{.OrganizationName}}</strong>! Your OpenIDX account is ready.</p><p><a href="{{.LoginLink}}">Go to your dashboard</a></p>`,
		Text: `Hello {{.Name}},

Welcome to {{.OrganizationName}}! Your OpenIDX account is ready.
Go to your dashboard: {{.LoginLink}}`,
	},
}

// StoredTemplate is what the page shows about a template beside its text.
type StoredTemplate struct {
	Name, Category string
	Variables      string // a JSON list
}

// StoredTemplates describes the templates of StoredDefaults, as v129 seeds them.
var StoredTemplates = map[string]StoredTemplate{
	"magic-link":         {"Magic Link Sign-In", "authentication", `["Name","MagicLink","ExpiryMinutes"]`},
	"user-invite":        {"User Invitation", "onboarding", `["InviterName","OrganizationName","InviteLink","ExpiryDate"]`},
	"password-reset":     {"Password Reset", "authentication", `["Name","ResetLink","ExpiryMinutes"]`},
	"email-verification": {"Email Verification", "onboarding", `["Name","VerifyLink","ExpiryHours"]`},
	"mfa-enrollment":     {"MFA Enrollment Reminder", "security", `["Name","EnrollLink"]`},
	"welcome":            {"Welcome", "onboarding", `["Name","OrganizationName","LoginLink"]`},
}
