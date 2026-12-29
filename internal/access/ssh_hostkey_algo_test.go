package access

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// An OpenSSH server holds an RSA, an ECDSA and an ed25519 host key, and an
// entry pins one of them. Whichever it pins, the client has to ask for that
// one: left to itself it is shown the ECDSA key and refuses the right host.
func TestAPinnedHostKeyOfAServerWithSeveral(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	var pins []ssh.PublicKey
	for _, k := range []any{edKey, ecKey, rsaKey} {
		signer, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		server.AddHostKey(signer)
		pins = append(pins, signer.PublicKey())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if s, _, _, err := ssh.NewServerConn(c, server); err == nil {
					_ = s.Close()
				}
			}()
		}
	}()

	dial := func(pin ssh.PublicKey) error {
		cfg, err := buildSSHClientConfig("u", "password", []byte("p"), string(ssh.MarshalAuthorizedKey(pin)))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Timeout = 5 * time.Second
		c, err := ssh.Dial("tcp", ln.Addr().String(), cfg)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	for _, pin := range pins {
		if err := dial(pin); err != nil {
			t.Errorf("the server's own %s key pinned: %v", pin.Type(), err)
		}
	}
	for _, pin := range pins {
		var stranger ssh.PublicKey
		switch pin.Type() {
		case ssh.KeyAlgoED25519:
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			stranger, _ = ssh.NewPublicKey(pub)
		case ssh.KeyAlgoECDSA256:
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			stranger, _ = ssh.NewPublicKey(&k.PublicKey)
		default:
			k, _ := rsa.GenerateKey(rand.Reader, 2048)
			stranger, _ = ssh.NewPublicKey(&k.PublicKey)
		}
		if err := dial(stranger); err == nil {
			t.Errorf("a %s key the server does not hold was accepted", pin.Type())
		}
	}
}
