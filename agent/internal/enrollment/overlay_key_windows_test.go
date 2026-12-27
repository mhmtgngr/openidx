//go:build windows

package enrollment

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The Windows step runs only tests it finds in Windows files.
func TestAnExchangedJWTIsDeletedOnWindows(t *testing.T)     { anExchangedJWTIsDeleted(t) }
func TestAnOlderAgentsFilesAreClosedOnWindows(t *testing.T) { anOlderAgentsFilesAreClosed(t) }

// assertClosed checks that an ordinary account may not read path: nothing is
// inherited from the directory, and the list names only SYSTEM, Administrators
// and the account that wrote the file.
func assertClosed(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	ctrl, _, err := sd.Control()
	require.NoError(t, err)
	assert.NotZero(t, ctrl&windows.SE_DACL_PROTECTED, "%s inherits its directory's permissions", path)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, dacl, "%s is open to everyone", path)
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(dacl, i, &ace))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		assert.True(t, sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.Equals(me.User.Sid),
			"%s may read %s", sid, path)
	}
}
