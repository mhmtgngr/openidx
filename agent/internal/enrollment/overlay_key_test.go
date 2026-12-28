package enrollment

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/secretfile"
)

// TestAnExchangedJWTIsDeleted: the one-time JWT is of use to nobody but a
// thief once the identity exists.
func TestAnExchangedJWTIsDeleted(t *testing.T) { anExchangedJWTIsDeleted(t) }

func anExchangedJWTIsDeleted(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"agent_id": "a-1", "device_id": "d-1", "auth_token": "t", "ziti_jwt": "one-time"})
	}))
	defer srv.Close()
	dir := t.TempDir()
	jwt := filepath.Join(dir, zitiJWTFile)
	prev := exchangeZitiJWT
	defer func() { exchangeZitiJWT = prev }()
	exchangeZitiJWT = func(got, identityPath string) error {
		assert.Equal(t, "one-time", got)
		assertClosed(t, jwt)
		return secretfile.WritePrivatePlain(identityPath, []byte(`{"id":{}}`))
	}

	res, err := Enroll(zap.NewNop(), srv.URL, "code", dir)
	require.NoError(t, err)
	assert.NotEmpty(t, res.ZitiIdentity)
	assertClosed(t, res.ZitiIdentity)
	_, err = os.Stat(jwt)
	assert.True(t, os.IsNotExist(err), "the used JWT is still on disk")
}

// TestAnOlderAgentsFilesAreClosed: the service repairs what is already there.
func TestAnOlderAgentsFilesAreClosed(t *testing.T) { anOlderAgentsFilesAreClosed(t) }

func anOlderAgentsFilesAreClosed(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	identity, jwt := filepath.Join(dir, zitiIdentityFile), filepath.Join(dir, zitiJWTFile)
	require.NoError(t, ProtectOverlayKey(dir), "nothing to protect is not an error")

	// Not exchanged yet: closed, and kept for the retry.
	require.NoError(t, os.WriteFile(jwt, []byte("one-time"), 0o644)) //nolint:gosec // G306: the state under test
	require.NoError(t, ProtectOverlayKey(dir))
	assertClosed(t, jwt)

	require.NoError(t, os.WriteFile(identity, []byte("the key"), 0o644)) //nolint:gosec // G306: the state under test
	require.NoError(t, ProtectOverlayKey(dir))
	assertClosed(t, identity)
	got, err := os.ReadFile(identity)
	require.NoError(t, err)
	assert.Equal(t, "the key", string(got))
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, left, 1, "the JWT and the temporary file are gone")
}
