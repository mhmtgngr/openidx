package admin

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// The Go sample is copied as it stands, so it imports what it uses, names
// nothing of ours, and does not wait for ever.
func TestTheGoSampleStandsOnItsOwn(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		src := generateGoSample(method, "https://api.example.test/x")
		file, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
		if err != nil {
			t.Fatalf("%s sample does not parse: %v", method, err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if name := path[strings.LastIndex(path, "/")+1:]; !strings.Contains(src, name+".") {
				t.Errorf("%s sample imports %s and does not use it", method, path)
			}
		}
		if !strings.Contains(src, `"time"`) || !strings.Contains(src, "http.Client{Timeout:") || strings.Contains(src, "playgroundClient") {
			t.Errorf("%s sample:\n%s", method, src)
		}
	}
}
