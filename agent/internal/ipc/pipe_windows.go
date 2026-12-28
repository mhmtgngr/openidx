//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Serve listens on the named pipe and returns the current status (from
// provider) as JSON to each client, until ctx is cancelled. Best-effort:
// individual connection errors are ignored.
func Serve(ctx context.Context, provider func() Status) error {
	return serve(ctx, pipeSDDL, provider)
}

func serve(ctx context.Context, sddl string, provider func() Status) error {
	cfg := &winio.PipeConfig{SecurityDescriptor: sddl}
	ln, err := winio.ListenPipe(PipeName, cfg)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				continue
			}
		}
		go func() {
			defer conn.Close()
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = json.NewEncoder(conn).Encode(provider())
		}()
	}
}

// checkPipeOwner reports why the pipe is not the service's. Any account can
// create a pipe of this name while the service is stopped, and would then tell
// the tray whatever it likes about this device. What it cannot do is own the
// pipe as SYSTEM or the Administrators group, which is who owns the service's.
func checkPipeOwner(conn net.Conn) error {
	h, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("cannot tell who owns the status pipe (%T)", conn)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(h.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the status pipe's owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the status pipe's owner: %w", err)
	}
	if owner == nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return fmt.Errorf("the status pipe belongs to %v, not to the OpenIDX service", owner)
	}
	return nil
}

// Query dials the service pipe and reads the current status. Returns an error
// if the service isn't running / the pipe isn't available.
//
// The pipe is opened for GENERIC_READ only. The default DialPipe asks for
// read and write, which the pipe's DACL no longer grants to a plain user (see
// pipeSDDL); the tray never writes to the service anyway.
func Query() (*Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := winio.DialPipeAccess(ctx, PipeName, windows.GENERIC_READ)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := checkPipeOwner(conn); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var s Status
	if err := json.NewDecoder(conn).Decode(&s); err != nil {
		return nil, err
	}
	return &s, nil
}
