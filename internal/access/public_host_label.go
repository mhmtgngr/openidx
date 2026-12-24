package access

import (
	"strings"
	"unicode"
)

// latinFold spells in plain letters the lower-case Latin letters an
// application's name commonly carries, for the host label built from the name.
var latinFold = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a", 'ą': "a", 'æ': "ae",
	'ç': "c", 'ć': "c", 'č': "c", 'ď': "d", 'đ': "d",
	'è': "e", 'é': "e", 'ê': "e", 'ë': "e", 'ę': "e", 'ě': "e",
	'ğ': "g", 'ì': "i", 'í': "i", 'î': "i", 'ï': "i", 'ı': "i",
	'ł': "l", 'ñ': "n", 'ń': "n", 'ň': "n",
	'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o", 'œ': "oe",
	'ř': "r", 'ś': "s", 'š': "s", 'ş': "s", 'ß': "ss", 'ť': "t",
	'ù': "u", 'ú': "u", 'û': "u", 'ü': "u", 'ů': "u",
	'ý': "y", 'ÿ': "y", 'ź': "z", 'ż': "z", 'ž': "z",
}

// publicHostLabel is the one host label an application's name gives: its
// letters and digits in lower case, the common Latin letters spelled plainly,
// every run of anything else as one hyphen, at most 63 characters. It is ""
// when the name holds nothing a host name can carry.
func publicHostLabel(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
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
