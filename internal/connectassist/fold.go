package connectassist

import (
	"strings"
	"unicode"
)

// turkish maps the letters Turkish adds to the ones a person types when they
// do not bother with them, and the two i's to one. unicode.ToLower alone turns
// "I" into "i" and leaves "ı" and "İ" apart, so "IK" would not find "İK".
var turkish = map[rune]rune{
	'İ': 'i', 'I': 'i', 'ı': 'i',
	'Ş': 's', 'ş': 's',
	'Ğ': 'g', 'ğ': 'g',
	'Ü': 'u', 'ü': 'u',
	'Ö': 'o', 'ö': 'o',
	'Ç': 'c', 'ç': 'c',
}

// Fold reduces text to what is compared: lower case, Turkish letters to their
// plain forms, everything that is not a letter or a digit to one space.
func Fold(s string) string {
	var b strings.Builder
	space := true // swallows leading separators
	for _, r := range s {
		if m, ok := turkish[r]; ok {
			r = m
		} else {
			r = unicode.ToLower(r)
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}
