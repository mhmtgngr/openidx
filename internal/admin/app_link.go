package admin

import (
	"net/url"
	"strings"
	"unicode"
)

const errUnsafeAppLink = "base_url must be an http or https address"

// safeAppLink reports whether an application's address can be a link in the
// portal, where every user assigned the application clicks it. An address with
// a scheme must be http or https: javascript: and data: run in the console's
// origin. One without a scheme ("app.example.com", "localhost:3000", "/path")
// is what people typed before this was checked, and stays editable.
func safeAppLink(raw string) bool {
	// A browser drops tabs and line ends inside an address, so "java\nscript:"
	// is a scheme to it.
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return false
	}
	raw = strings.TrimSpace(raw)
	scheme, rest, found := strings.Cut(raw, ":")
	if !found || strings.ContainsAny(scheme, "/?#") {
		return true
	}
	switch strings.ToLower(scheme) {
	case "http", "https":
		u, err := url.Parse(raw)
		return err == nil && u.Host != ""
	}
	// host:port without a scheme.
	return (strings.Contains(scheme, ".") || strings.EqualFold(scheme, "localhost")) &&
		rest != "" && rest[0] >= '0' && rest[0] <= '9'
}
