// Command e2e-journey is the CI journey's test tool: the fake server, and the
// waits and the revoke the workflow runs against it and against the installed
// agent (.github/workflows/windows-client-build.yml, windows-journey). It is
// not part of any package or release.
//
//	e2e-journey serve  -contract api/agent-v1 -token T -ca ca.pem
//	e2e-journey wait   [-timeout 60s] server up|enrolled|reported|refused-revoked
//	e2e-journey wait   [-timeout 60s] service enrolled|revoked
//	e2e-journey wait   [-timeout 60s] tray STATE LOGFILE   (a devicestate key: trusted, revoked, ...)
//	e2e-journey revoke
//	e2e-journey state                 what the fake server saw
//	e2e-journey status                what the service answers on its pipe
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/e2efake"
	"github.com/openidx/openidx/agent/internal/ipc"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "e2e-journey:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("want serve, wait, revoke, state or status")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18443", "serve: the agent routes, over TLS")
	admin := fs.String("admin", "127.0.0.1:18444", "the journey's own interface, loopback HTTP")
	contract := fs.String("contract", "api/agent-v1", "serve: the golden messages")
	token := fs.String("token", "", "serve: the enrolment token")
	caFile := fs.String("ca", "ca.pem", "serve: where to write the test CA")
	timeout := fs.Duration("timeout", time.Minute, "wait: how long")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	adminURL := "http://" + *admin

	switch args[0] {
	case "serve":
		return serve(*listen, *admin, *contract, *token, *caFile)
	case "wait":
		var check e2efake.Check
		switch what := fs.Args(); {
		case len(what) == 2 && what[0] == "server":
			check = e2efake.ServerSaw(adminURL, what[1])
		case len(what) == 2 && what[0] == "service":
			check = e2efake.ServiceShows(ipc.Query, what[1])
		case len(what) == 3 && what[0] == "tray":
			check = e2efake.TrayShows(what[2], what[1])
		default:
			return fmt.Errorf("cannot wait for %q", what)
		}
		if err := e2efake.Wait(context.Background(), *timeout, time.Second, check); err != nil {
			return err
		}
		fmt.Println("ok:", fs.Args())
		return nil
	case "status":
		st, err := ipc.Query()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(st)
	case "revoke", "state":
		method := http.MethodGet
		if args[0] == "revoke" {
			method = http.MethodPost
		}
		st, err := e2efake.ServerState(context.Background(), method, adminURL+"/"+args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func serve(listen, admin, contract, token, caFile string) error {
	logger, err := zap.NewProduction()
	if err != nil {
		return err
	}
	srv, err := e2efake.New(logger, contract, token)
	if err != nil {
		return err
	}
	caPEM, cert, err := e2efake.TestCA()
	if err != nil {
		return err
	}
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil { //nolint:gosec // a public certificate
		return err
	}
	l, err := tls.Listen("tcp", listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	al, err := net.Listen("tcp", admin)
	if err != nil {
		return err
	}
	done := make(chan error, 2)
	for _, s := range []struct {
		l net.Listener
		h http.Handler
	}{{l, srv}, {al, srv.Admin()}} {
		go func() {
			done <- (&http.Server{Handler: s.h, ReadHeaderTimeout: 10 * time.Second}).Serve(s.l)
		}()
	}
	logger.Info("serving", zap.String("agent", listen), zap.String("admin", admin))
	return <-done
}
