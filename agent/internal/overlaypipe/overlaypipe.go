// Package overlaypipe lets a program in the signed-in user's session reach the
// OpenZiti overlay through the Windows service, without being able to read the
// device's overlay key.
//
// The key is a file that only SYSTEM and administrators may open: whoever has a
// copy can be this device from any other machine. The tray (remote-support
// signaling) and the desktop engine (network apps) still need connections, so
// they name a service on a local pipe and the service dials it for them.
//
// The protocol is one JSON line each way, then the raw connection.
//
// The device key is the service's in the same way, so the same pipe signs the
// few requests such a program makes to the server as this device: one line with
// the request, one with its signature.
package overlaypipe

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"sync"
	"time"
)

const (
	// maxLine bounds a request or a reply.
	maxLine = 4 << 10
	// requestTimeout is how long a caller may take to say what it wants.
	requestTimeout = 5 * time.Second
	// dialTimeout is how long a caller waits for the service to connect.
	dialTimeout = 45 * time.Second
	// signTimeout is how long a caller waits for a signature; a TPM takes a
	// moment, and a caller without an answer sends its request unsigned.
	signTimeout = 10 * time.Second
)

// Needed reports whether the overlay key belongs to another account, so that a
// connection has to be asked for with Dial.
func Needed(identityFile string) bool {
	f, err := os.Open(identityFile) //nolint:gosec // G304: the agent's own identity file
	if err == nil {
		_ = f.Close()
	}
	return errors.Is(err, fs.ErrPermission)
}

// Signer signs one request to the server with the device key, or says why not.
type Signer func(method, path string, body []byte) (timestamp, signature string, err error)

type request struct {
	Service string `json:"service,omitempty"`
	// Sign asks for a signature instead of a connection. A service that
	// predates it sees no service name and answers with an error.
	Sign *signRequest `json:"sign,omitempty"`
}

type signRequest struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   []byte `json:"body,omitempty"`
}

type reply struct {
	Error     string `json:"error,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// handle serves one caller: it reads the service's name, dials it, answers, and
// copies both ways until either side closes; or it signs one request.
func handle(conn net.Conn, dial func(service string) (net.Conn, error), sign Signer) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))
	var req request
	if err := readLine(conn, &req); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if req.Sign != nil {
		var rep reply
		var err error
		if rep.Timestamp, rep.Signature, err = sign(req.Sign.Method, req.Sign.Path, req.Sign.Body); err != nil {
			rep = reply{Error: err.Error()}
		}
		_ = writeLine(conn, rep)
		return
	}
	if req.Service == "" {
		_ = writeLine(conn, reply{Error: "service is required"})
		return
	}
	overlay, err := dial(req.Service)
	if err != nil {
		_ = writeLine(conn, reply{Error: err.Error()})
		return
	}
	defer overlay.Close()
	if err := writeLine(conn, reply{}); err != nil {
		return
	}
	var once sync.Once
	done := make(chan struct{})
	cp := func(dst io.Writer, src io.Reader) {
		_, _ = io.Copy(dst, src)
		once.Do(func() { close(done) })
	}
	go cp(overlay, conn)
	go cp(conn, overlay)
	<-done
}

// open asks for service on a connection to the broker. On success conn carries
// the overlay connection; otherwise it is closed.
func open(conn net.Conn, service string) (net.Conn, error) {
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	err := writeLine(conn, request{Service: service})
	var rep reply
	if err == nil {
		err = readLine(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("the OpenIDX service could not open %q: %w", service, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// askSignature asks for a signature on a connection to the broker and closes it.
func askSignature(conn net.Conn, method, path string, body []byte) (timestamp, signature string, err error) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(signTimeout))
	err = writeLine(conn, request{Sign: &signRequest{Method: method, Path: path, Body: body}})
	var rep reply
	if err == nil {
		err = readLine(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err == nil && (rep.Timestamp == "" || rep.Signature == "") {
		err = errors.New("no signature in the answer")
	}
	if err != nil {
		return "", "", fmt.Errorf("the OpenIDX service did not sign the request: %w", err)
	}
	return rep.Timestamp, rep.Signature, nil
}

func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// readLine reads up to the newline and no further: what follows belongs to the
// connection.
func readLine(r io.Reader, v any) error {
	line := make([]byte, 0, 128)
	b := make([]byte, 1)
	for len(line) < maxLine {
		if _, err := io.ReadFull(r, b); err != nil {
			return err
		}
		if b[0] == '\n' {
			return json.Unmarshal(line, v)
		}
		line = append(line, b[0])
	}
	return errors.New("the line is too long")
}
