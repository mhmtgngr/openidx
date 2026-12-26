package directory

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/netutil"
)

// The HR provider in these tests is a server on loopback, which the real client
// refuses.
var realHRISHTTPClient = HRISHTTPClient

func init() {
	HRISHTTPClient = func() *http.Client { return &http.Client{Timeout: 5 * time.Second} }
}

func TestAnHRISBaseURLCannotBeThisHost(t *testing.T) {
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()
	if _, err := realHRISHTTPClient().Get(srv.URL); reached || !errors.Is(err, netutil.ErrDestinationNotAllowed) {
		t.Errorf("reached=%v err=%v", reached, err)
	}
}
