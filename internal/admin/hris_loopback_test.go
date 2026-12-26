package admin

import (
	"net/http"
	"time"

	"github.com/openidx/openidx/internal/directory"
)

// The HR provider in these tests is a server on loopback, which the real client
// refuses.
func init() {
	directory.HRISHTTPClient = func() *http.Client { return &http.Client{Timeout: 5 * time.Second} }
}
