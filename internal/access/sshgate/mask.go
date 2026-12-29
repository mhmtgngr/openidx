package sshgate

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// maskedCommandMax is how much of a command an event or an approval keeps.
const maskedCommandMax = 500

// secretValue is one shell word, so that masking it hides no other command and
// no redirection.
const secretValue = `("[^"]*"|'[^']*'|[^\s;&|<>]+)`

var secretPatterns = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?i)((?:password|passwd|passphrase|pwd|pass|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w-]*(?:=|\s+=\s*|\s*:\s*))` + secretValue), "${1}****"},
	{regexp.MustCompile(`(?i)(--?(?:password|passwd|passphrase|token|secret|client-secret|api-key|apikey)[ =])` + secretValue), "${1}****"},
	{regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token|apikey)?\s*)[^\s"']+`), "${1}****"},
	{regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`), "${1}****@"},
	{regexp.MustCompile(`(\bsshpass\s+-p\s*)` + secretValue), "${1}****"},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^;|&]*?\s-p)([^\s;&|<>]+)`), "${1}****"},
	{regexp.MustCompile(`(\s(?:-u|--user)\s+[^\s:]+:)` + secretValue), "${1}****"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*`), "****"},
	{regexp.MustCompile(`(\b(?:echo|printf)\s+)` + secretValue + `(\s*\|\s*(?:sudo\s+-S|chpasswd|passwd|docker\s+login))`), "${1}****${3}"},
}

// maskSecrets replaces what looks like a secret in a command. A value holding
// a command substitution is left as it is: it runs, so it is not hidden.
func maskSecrets(cmd string) string {
	for _, p := range secretPatterns {
		cmd = p.re.ReplaceAllStringFunc(cmd, func(m string) string {
			if strings.Contains(m, "$(") || strings.Contains(m, "`") {
				return m
			}
			return p.re.ReplaceAllString(m, p.with)
		})
	}
	return strings.TrimSpace(cmd)
}

// MaskSecrets masks a command and cuts it short, before it is written to an
// event or shown to an approver.
func MaskSecrets(cmd string) string {
	cmd = maskSecrets(cmd)
	if len(cmd) > maskedCommandMax {
		cut := maskedCommandMax
		for cut > 0 && !utf8.RuneStart(cmd[cut]) {
			cut--
		}
		cmd = cmd[:cut] + "..."
	}
	return cmd
}
