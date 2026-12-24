package access

import (
	"net/url"
	"strings"
)

// A route's rule about request.path is a pattern over the target as sent. The
// application decodes and normalises what it receives, so a second spelling of
// a path ("/%61dmin", "//admin", "/a/../admin") would be judged as one path and
// served as another. Such a target is not judged at all: it is refused, on both
// proxy paths, and only for a route whose rule reads the path.

// codeAmbiguousPath is the code of that refusal.
const codeAmbiguousPath = "ambiguous_path"

// ambiguousPath reports whether the path part of a request-target can be read
// as another path than the one written. The query is never inspected.
func ambiguousPath(target string) bool {
	path, _, _ := strings.Cut(target, "?")
	// An absolute or asterisk form is not what a path pattern is written on.
	if !strings.HasPrefix(path, "/") {
		return true
	}
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c <= ' ' || c == 0x7f || c == '#' || c == '\\':
			// Not a path byte: an edge or an application may cut or rewrite there.
			return true
		case c == ';':
			// A path parameter: servlet containers drop it from the segment.
			return true
		case c == '%':
			if i+2 >= len(path) {
				return true
			}
			v, err := url.PathUnescape(path[i : i+3])
			if err != nil || ambiguousEncoding(v[0]) {
				return true
			}
			// "%2541" is "%41" once decoded, and "A" if decoded again.
			if v[0] == '%' && i+4 < len(path) {
				if _, err := url.PathUnescape("%" + path[i+3:i+5]); err == nil {
					return true
				}
			}
		}
	}
	segments := strings.Split(path[1:], "/")
	for i, segment := range segments {
		// The last segment is empty when the path ends in a slash.
		if segment == "." || segment == ".." || (segment == "" && i < len(segments)-1) {
			return true
		}
	}
	return false
}

// originForm is a request line's target without the scheme and authority of the
// absolute form ("http://host/a"), otherwise unchanged. net/url's re-encoding
// of a target can change its spelling (a raw '#' becomes %23, and beside a byte
// it escapes, %2F becomes '/'), so the built-in proxy checks the sent one too.
func originForm(target string) string {
	if strings.HasPrefix(target, "/") {
		return target
	}
	_, rest, ok := strings.Cut(target, "://")
	if !ok {
		return target
	}
	i := strings.IndexAny(rest, "/?#")
	if i < 0 {
		return "/"
	}
	if rest[i] != '/' {
		return "/" + rest[i:]
	}
	return rest[i:]
}

// ambiguousEncoding reports whether percent-encoding the byte b writes a path
// an application may read as a different one: an unreserved character
// (RFC 3986), a separator, or NUL.
func ambiguousEncoding(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	return strings.IndexByte("-._~/\\;\x00", b) >= 0
}
