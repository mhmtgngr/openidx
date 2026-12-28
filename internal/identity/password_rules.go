package identity

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/syssettings"
)

// The rules for a new password, one set for every way to set one: the profile
// page, a sign-in that asks for a change, a reset link, an invitation and an
// administrator. They follow NIST SP 800-63B: length, and a refusal of what an
// attacker tries first. There is no rule about kinds of characters; those make
// people choose "Password1!".
//
// The minimum length is Settings, Security in the console.
const (
	defaultPasswordMinLength = 12
	// passwordLengthFloor holds whatever the settings say.
	passwordLengthFloor = 8
	// passwordLengthCeiling keeps a typing mistake in the settings from
	// refusing every password.
	passwordLengthCeiling = 128
)

// commonPasswords are the entries of 8 characters or more of the list Django
// ships (django/contrib/auth/common-passwords.txt.gz, BSD-3-Clause), compiled
// by Royce Williams from published breaches. Lower case, sorted.
//
//go:embed common_passwords.txt
var commonPasswordsFile string

var commonPasswords = strings.Split(strings.TrimSuffix(commonPasswordsFile, "\n"), "\n")

// PasswordPolicyError is a new password the rules refuse. Its text is for the
// person who chose it.
type PasswordPolicyError struct{ Violations []string }

func (e *PasswordPolicyError) Error() string { return strings.Join(e.Violations, "; ") }

// passwordMinLength is the console's setting, within the bounds above. Settings
// that cannot be read give the default, not the floor.
func (s *Service) passwordMinLength(ctx context.Context) int {
	if s.db == nil || s.db.Pool == nil {
		return defaultPasswordMinLength
	}
	settings, err := syssettings.Load(ctx, s.db.Pool)
	if err != nil {
		if !errors.Is(err, syssettings.ErrNotConfigured) && s.logger != nil {
			s.logger.Warn("the password settings could not be read; using the default minimum length", zap.Error(err))
		}
		return defaultPasswordMinLength
	}
	if n := settings.Security.PasswordPolicy.MinLength; n > 0 {
		return min(max(n, passwordLengthFloor), passwordLengthCeiling)
	}
	return defaultPasswordMinLength
}

// CheckNewPassword returns a *PasswordPolicyError when the rules refuse
// password. words are what an attacker who knows the account would try: its
// user name and address.
func (s *Service) CheckNewPassword(ctx context.Context, password string, words ...string) error {
	var refused []string
	if n := s.passwordMinLength(ctx); utf8.RuneCountInString(password) < n {
		refused = append(refused, fmt.Sprintf("password must be at least %d characters long", n))
	}
	return s.checkGuessable(ctx, password, refused, words)
}

// CheckNewDirectoryPassword is CheckNewPassword for an account whose password
// is kept in LDAP or Active Directory. The length is the directory's to rule.
func (s *Service) CheckNewDirectoryPassword(ctx context.Context, password string, words ...string) error {
	return s.checkGuessable(ctx, password, nil, words)
}

// checkGuessable adds to refused why password is one that would be tried.
func (s *Service) checkGuessable(ctx context.Context, password string, refused, words []string) error {
	words = append(slices.Clone(words), s.organizationWords(ctx)...)
	if isCommonPassword(password) {
		refused = append(refused, "password is one of the most common passwords")
	}
	if restsOnWords(password, words) {
		refused = append(refused, "password must not be based on your name, your address, your organization's or the product's name")
	}
	if len(refused) == 0 && s.isBreached(ctx, password) {
		refused = append(refused, "password has appeared in a data breach; choose another")
	}
	if len(refused) > 0 {
		return &PasswordPolicyError{Violations: refused}
	}
	return nil
}

// organizationWords are the names of the caller's organization. Without them
// the check is weaker, not wrong, so a failed read adds none.
func (s *Service) organizationWords(ctx context.Context) []string {
	org, err := orgctx.From(ctx)
	if err != nil || s.db == nil || s.db.Pool == nil {
		return nil
	}
	var name, slug, domain string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(name, ''), COALESCE(slug, ''), COALESCE(domain, '') FROM organizations WHERE id = $1`,
		org.ID).Scan(&name, &slug, &domain); err != nil {
		if s.logger != nil {
			s.logger.Warn("a new password was not checked against the organization's name", zap.Error(err))
		}
		return nil
	}
	label, _, _ := strings.Cut(domain, ".")
	return []string{name, slug, domain, label}
}

func isCommonPassword(password string) bool {
	_, found := slices.BinarySearch(commonPasswords, strings.ToLower(password))
	return found
}

// restsOnWords reports whether fewer than 8 characters are left of password
// once the words are taken out. A long password may mention a name; it may not
// consist of one.
func restsOnWords(password string, words []string) bool {
	left := strings.ToLower(password)
	contained := false
	for _, w := range append([]string{"openidx"}, words...) {
		w = strings.ToLower(strings.TrimSpace(w))
		local, domain, _ := strings.Cut(w, "@")
		company, _, _ := strings.Cut(domain, ".")
		for _, part := range []string{w, local, company} {
			if utf8.RuneCountInString(part) >= 4 && strings.Contains(left, part) {
				left = strings.ReplaceAll(left, part, "")
				contained = true
			}
		}
	}
	return contained && utf8.RuneCountInString(left) < passwordLengthFloor
}

// isBreached asks Have I Been Pwned, which is sent the first five characters of
// the password's SHA-1 and nothing else. A service that does not answer must
// not keep people from changing a password, so it counts as "no".
func (s *Service) isBreached(ctx context.Context, password string) bool {
	if s.cfg == nil || !s.cfg.PasswordBreachCheck {
		return false
	}
	found, _, err := s.CheckCompromisedPassword(ctx, password)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("a new password was not checked against known breaches", zap.Error(err))
		}
		return false
	}
	return found
}
