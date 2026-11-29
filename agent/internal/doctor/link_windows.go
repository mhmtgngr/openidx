//go:build windows

package doctor

import (
	"context"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Link asks Windows for the connectivity of every connection profile (the
// same verdict the taskbar's network icon shows). PowerShell is run from the
// system directory, never from PATH.
func (realProbes) Link(ctx context.Context) LinkState {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return linkFromInterfaces()
	}
	ps := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		"(Get-NetConnectionProfile).IPv4Connectivity").Output()
	if err != nil {
		return linkFromInterfaces()
	}
	return parseWindowsConnectivity(string(out))
}
