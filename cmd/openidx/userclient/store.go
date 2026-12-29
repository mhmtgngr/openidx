// Package userclient is the end-user half of the openidx command: signing in
// through the browser, keeping the tokens, and calling the APIs a person uses.
package userclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// ErrNotSignedIn means there are no stored tokens.
var ErrNotSignedIn = errors.New("not signed in: run 'openidx login --server <url>'")

// Session is what a sign-in leaves on disk. The endpoints are the ones the
// discovery document named, checked against the issuer at sign-in.
type Session struct {
	Server             string    `json:"server"`
	ClientID           string    `json:"client_id"`
	TokenEndpoint      string    `json:"token_endpoint"`
	UserInfoEndpoint   string    `json:"userinfo_endpoint"`
	RevocationEndpoint string    `json:"revocation_endpoint"`
	AccessToken        string    `json:"access_token"`
	RefreshToken       string    `json:"refresh_token,omitempty"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// Store keeps one Session in one file, mode 0600, in a directory of mode 0700.
type Store struct{ Dir string }

// DefaultStore is the openidx directory in the user's configuration directory.
func DefaultStore() (Store, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return Store{}, fmt.Errorf("find the configuration directory: %w", err)
	}
	return Store{Dir: filepath.Join(base, "openidx")}, nil
}

func (s Store) path() string { return filepath.Join(s.Dir, "credentials.json") }

// prepare makes the directory, or tightens one that already exists. A symbolic
// link in its place is refused.
func (s Store) prepare() error {
	if err := os.MkdirAll(filepath.Dir(s.Dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(s.Dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(s.Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", s.Dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return os.Chmod(s.Dir, 0o700)
	}
	return nil
}

// Lock takes the store's lock, waiting for another openidx process to let go.
// Everything that reads the tokens in order to replace them holds it, so two
// processes never present the same refresh token.
func (s Store) Lock() (unlock func(), err error) {
	if err := s.prepare(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, "credentials.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock the credentials: %w", err)
	}
	// Closing the file releases the lock.
	return func() { _ = f.Close() }, nil
}

// Load reads the stored session. A file other accounts can read is refused.
func (s Store) Load() (*Session, error) {
	info, err := os.Lstat(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotSignedIn
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("%s must be a file only you can read (mode 0600); run 'openidx logout' and sign in again", s.path())
	}
	raw, err := os.ReadFile(s.path())
	if err != nil {
		return nil, err
	}
	var session Session
	// The parse error is left out: it can quote the file.
	if json.Unmarshal(raw, &session) != nil || session.AccessToken == "" {
		return nil, fmt.Errorf("%s is damaged; run 'openidx logout' and sign in again", s.path())
	}
	return &session, nil
}

// Save replaces the stored session. The new file is created 0600 under another
// name and renamed over the old one, so it is never readable by others and
// never half written.
func (s Store) Save(session *Session) error {
	if err := s.prepare(); err != nil {
		return err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, "credentials-*.tmp") // 0600, O_EXCL
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone already after the rename
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path())
}

// Delete removes the stored session.
func (s Store) Delete() error {
	if err := os.Remove(s.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
