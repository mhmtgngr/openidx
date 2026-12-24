package access

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// latinFold spells in plain letters the lower-case Latin letters that are not a
// plain letter with a mark. The marked ones are taken apart by norm.NFD.
var latinFold = map[rune]string{
	'æ': "ae", 'œ': "oe", 'ß': "ss", 'þ': "th", 'ð': "d", 'đ': "d", 'ħ': "h",
	'ı': "i", 'ł': "l", 'ø': "o", 'ŧ': "t", 'ŋ': "n",
}

// publicHostLabel is the one host label an application's name gives: its
// letters and digits in lower case, Latin letters spelled plainly,
// every run of anything else as one hyphen, at most 63 characters. It is ""
// when the name holds nothing a host name can carry.
func publicHostLabel(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range norm.NFD.String(strings.ToLower(name)) {
		plain, folded := latinFold[r]
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			plain = string(r)
		case folded:
		case unicode.Is(unicode.Mn, r):
			// A combining mark belongs to the letter before it.
			continue
		default:
			hyphen = b.Len() > 0
			continue
		}
		if hyphen {
			b.WriteByte('-')
			hyphen = false
		}
		b.WriteString(plain)
	}
	label := b.String()
	if len(label) > 63 {
		label = strings.TrimRight(label[:63], "-")
	}
	return label
}
