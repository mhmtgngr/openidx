package middleware

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A panic on the service's router is logged without the request's credentials:
// gin's debug-mode dump of the request holds no header and no query.
func TestARecoveredPanicOnTheServiceRouterIsLoggedWithoutCredentials(t *testing.T) {
	mode, out := gin.Mode(), gin.DefaultErrorWriter
	gin.SetMode(gin.DebugMode) // the mode in which gin dumps the request
	t.Cleanup(func() { gin.SetMode(mode); gin.DefaultErrorWriter = out })

	secrets := []string{"cookie-secret", "key-secret", "query-secret"}
	for _, ours := range []bool{false, true} {
		var logged bytes.Buffer
		gin.DefaultErrorWriter = &logged // read when the recovery is built
		router := gin.New()
		if ours {
			UseRecovery(router)
		} else {
			router.Use(gin.Recovery())
		}
		var seen string
		// A middleware inside, as the access log is: a request that does not
		// panic keeps its headers and query.
		router.Use(func(c *gin.Context) {
			c.Next()
			seen = c.Request.Header.Get("X-Api-Key") + " " + c.Request.URL.RawQuery
		})
		router.GET("/panic", func(*gin.Context) { panic("boom") })
		router.GET("/fine", func(c *gin.Context) { c.Status(http.StatusOK) })
		send := func(path string) int {
			req := httptest.NewRequest(http.MethodGet, path+"?key=query-secret", nil)
			req.Header.Set("Cookie", "s=cookie-secret")
			req.Header.Set("X-Api-Key", "key-secret")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			return w.Code
		}

		if code := send("/fine"); code != http.StatusOK || seen != "key-secret key=query-secret" {
			t.Fatalf("ours=%v: a request without a panic: %d, the inner middleware saw %q", ours, code, seen)
		}
		if code := send("/panic"); code != http.StatusInternalServerError || !strings.Contains(logged.String(), "boom") {
			t.Fatalf("ours=%v: %d, log %q", ours, code, logged.String())
		}
		for _, secret := range secrets {
			// Without the scrub the dump does hold them: the check can fail.
			if strings.Contains(logged.String(), secret) == ours {
				t.Errorf("ours=%v: %s in the log: %v", ours, secret, !ours)
			}
		}
	}
}

// gin's recovery on its own is what logs the credentials, so every router
// takes UseRecovery. An application host builds its own chain, with the same
// scrub inside.
func TestNoRouterUsesTheBareRecovery(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	allowed := map[string]bool{
		"internal/common/middleware/recovery.go": true,
		"internal/access/application_chain.go":   true,
	}
	found := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, bare := range []string{"gin.Recovery(", "gin.RecoveryWith", "gin.CustomRecovery", "gin.Default("} {
				if !bytes.Contains(src, []byte(bare)) {
					continue
				}
				if allowed[filepath.ToSlash(rel)] {
					found++
				} else {
					t.Errorf("%s uses %s; use middleware.UseRecovery", rel, bare)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found != len(allowed) {
		t.Errorf("found the recovery in %d of the %d files that may use it; the search no longer sees it", found, len(allowed))
	}
}
