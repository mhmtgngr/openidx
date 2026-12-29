package sshgate

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"
)

// Upstream is the target side of one gate connection.
type Upstream struct {
	// Client is logged in to the target with the vault credential.
	Client  *ssh.Client
	Control Control
	// AllowSFTP lets the sftp subsystem through.
	AllowSFTP bool
	// Done is closed when the session must end (ended by a sponsor, the kill
	// switch, the sweep).
	Done  <-chan struct{}
	Close func()
}

// Backend is the service behind the listener.
type Backend interface {
	// Redeem spends a one-time login.
	Redeem(ctx context.Context, user, password string) (Ticket, error)
	// Open checks that the session is still allowed and connects to the target.
	Open(ctx context.Context, t Ticket) (*Upstream, error)
}

// HostKey derives the gate's host key from a secret every replica shares, so
// that the key guacd is told to expect is the key of whichever replica it
// reaches. Without a secret the key is new on every start.
func HostKey(secret []byte) (ssh.Signer, error) {
	seed := make([]byte, ed25519.SeedSize)
	if len(secret) == 0 {
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
	} else {
		k, err := hkdf.Key(sha256.New, secret, nil, "openidx ssh gate host key v1", ed25519.SeedSize)
		if err != nil {
			return nil, err
		}
		seed = k
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// maxConnections bounds the gate's concurrent connections.
const maxConnections = 512

// Server is the gate's SSH listener. It accepts only one-time logins the
// service issued.
type Server struct {
	backend Backend
	hostKey ssh.Signer
	log     *zap.Logger

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	ln     net.Listener
	closed bool
}

// NewServer returns a gate over backend.
func NewServer(backend Backend, hostKey ssh.Signer, log *zap.Logger) *Server {
	return &Server{backend: backend, hostKey: hostKey, log: log, conns: map[net.Conn]struct{}{}}
}

// Serve accepts connections on ln until Close.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		full := len(s.conns) >= maxConnections || s.closed
		if !full {
			s.conns[conn] = struct{}{}
		}
		s.mu.Unlock()
		if full {
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			s.handle(conn)
		}()
	}
}

// Close stops the listener and drops every connection.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) handle(conn net.Conn) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ticket Ticket
	cfg := &ssh.ServerConfig{
		MaxAuthTries: 2,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			actx, done := context.WithTimeout(ctx, 10*time.Second)
			defer done()
			t, err := s.backend.Redeem(actx, meta.User(), string(password))
			if err != nil {
				return nil, ErrNoTicket
			}
			ticket = t
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(s.hostKey)

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	server, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		s.log.Info("ssh gate: a connection was refused", zap.Error(err))
		return
	}
	_ = conn.SetDeadline(time.Time{})
	defer server.Close()

	up, err := s.backend.Open(ctx, ticket)
	if err != nil {
		s.log.Warn("ssh gate: the session could not be opened",
			zap.String("session_id", ticket.SessionID), zap.Error(err))
		return
	}
	defer up.Close()

	go func() {
		select {
		case <-up.Done:
			_ = server.Close()
			_ = up.Client.Close()
		case <-ctx.Done():
		}
	}()
	// The target going away ends the session.
	go func() {
		_ = up.Client.Wait()
		_ = server.Close()
	}()
	// Port forwarding and every other global request is refused.
	go ssh.DiscardRequests(requests)

	var wg sync.WaitGroup
	for nc := range channels {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "only session channels are allowed")
			continue
		}
		wg.Add(1)
		go func(nc ssh.NewChannel) {
			defer wg.Done()
			relayChannel(ctx, nc, up, s.log)
		}(nc)
	}
	cancel()
	_ = up.Client.Close()
	wg.Wait()
}
