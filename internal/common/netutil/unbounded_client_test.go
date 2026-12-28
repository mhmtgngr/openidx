package netutil

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Go's default HTTP client waits for ever. A service that uses it holds the
// caller's request for as long as the other side likes.
var unboundedClient = regexp.MustCompile(`http\.DefaultClient\b|\bhttp\.(Get|Head|Post|PostForm)\(|&http\.Client\{\}`)

func TestEveryOutboundCallHasATimeLimit(t *testing.T) {
	for _, bad := range []string{"http.DefaultClient.Do(req)", "http.Post(u, c, b)", "c := &http.Client{}"} {
		if !unboundedClient.MatchString(bad) {
			t.Fatalf("the check does not see %q", bad)
		}
	}
	scanned := 0
	for _, root := range []string{"../../../internal", "../../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			scanned++
			for i, line := range strings.Split(string(src), "\n") {
				code, _, _ := strings.Cut(line, "//")
				if unboundedClient.MatchString(code) {
					t.Errorf("%s:%d calls out with no time limit: %s", path, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 200 {
		t.Fatalf("scanned %d files, so this checked next to nothing", scanned)
	}
}
