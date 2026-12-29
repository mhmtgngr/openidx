package overlaypipe

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const pipeName = `\\.\pipe\openidx-agent-overlay`

// callerAccess is read and write without FILE_CREATE_PIPE_INSTANCE, which
// GENERIC_WRITE would include: with it an ordinary account could add its own
// end to the service's pipe and answer in its place.
const callerAccess = 0x12019b

// pipeSDDL lets people signed in at this machine (IU) connect; SYSTEM and
// administrators have full control. An account that only reaches the machine
// over the network is not in the list.
const pipeSDDL = "D:P(A;;0x12019b;;;IU)(A;;GA;;;SY)(A;;GA;;;BA)"

// Serve dials overlay services, and signs requests, for the signed-in user's
// programs until ctx is cancelled.
func Serve(ctx context.Context, dial func(service string) (net.Conn, error), sign Signer) error {
	return serve(ctx, pipeName, pipeSDDL, dial, sign)
}

func serve(ctx context.Context, name, sddl string, dial func(service string) (net.Conn, error), sign Signer) error {
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: sddl})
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
			if ctx.Err() != nil {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handle(conn, dial, sign)
	}
}

// Dial opens an overlay connection to service through the OpenIDX service.
func Dial(service string) (net.Conn, error) { return dialPipe(pipeName, service) }

// Sign asks the OpenIDX service to sign one request with the device key.
func Sign(method, path string, body []byte) (timestamp, signature string, err error) {
	conn, err := connect(pipeName)
	if err != nil {
		return "", "", err
	}
	return askSignature(conn, method, path, body)
}

func dialPipe(name, service string) (net.Conn, error) {
	conn, err := connect(name)
	if err != nil {
		return nil, err
	}
	return open(conn, service)
}

// connect opens the service's pipe, once it is known to be the service's.
func connect(name string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := winio.DialPipeAccess(ctx, name, callerAccess)
	if err != nil {
		return nil, err
	}
	if err := CheckOwner(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// CheckOwner reports why a pipe is not the OpenIDX service's. Any account can
// create a pipe of the service's name while the service is stopped, and would
// then answer in its place. What it cannot do is own the pipe as SYSTEM or the
// Administrators group, which is who owns the service's.
func CheckOwner(conn net.Conn) error {
	h, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("cannot tell who owns the pipe (%T)", conn)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(h.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the pipe's owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the pipe's owner: %w", err)
	}
	if owner == nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return fmt.Errorf("the pipe belongs to %v, not to the OpenIDX service", owner)
	}
	return nil
}
