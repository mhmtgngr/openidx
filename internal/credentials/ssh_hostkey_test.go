package credentials

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// An OpenSSH server holds host keys of several types and a rotation is
// configured with one of them: the client has to ask for that one.
func TestRotationReachesAServerWithSeveralHostKeys(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
		conf := sshConf{host: "127.0.0.1", port: ln.Addr().(*net.TCPAddr).Port, hostKey: string(ssh.MarshalAuthorizedKey(pin))}
		c, err := sshDialAs(context.Background(), conf, "u", ssh.Password("p"))
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	for _, pin := range pins {
		if err := dial(pin); err != nil {
			t.Errorf("the server's own %s key: %v", pin.Type(), err)
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := ssh.NewPublicKey(other)
	if dial(stranger) == nil {
		t.Error("a key the server does not hold was accepted")
	}
}
