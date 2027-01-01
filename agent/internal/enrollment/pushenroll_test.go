package enrollment

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The server issues a device secret only to a client that says it keeps it.
func TestCompletePushEnrollSaysItKeepsTheSecret(t *testing.T) {
	var got map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"device_secret":"s3cret","user_id":"u1"}`))
	}))
	defer srv.Close()

	secret, owner, err := CompletePushEnroll(srv.URL, "/enroll", "ticket", "tok", "android", "Pixel", false)
	if err != nil || secret != "s3cret" || owner != "u1" {
		t.Fatalf("secret %q, owner %q, err %v", secret, owner, err)
	}
	if got["device_secret_supported"] != true {
		t.Fatalf("request %v does not declare device_secret_supported", got)
	}
}
