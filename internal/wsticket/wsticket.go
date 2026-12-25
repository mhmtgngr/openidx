// Package wsticket gives a browser a way to authenticate a WebSocket without
// putting its access token in the handshake.
//
// A browser cannot set an Authorization header on a WebSocket. The console asks
// for a ticket over an ordinary authenticated request and opens the socket with
// the ticket as the subprotocol "ticket.<value>". A ticket opens one socket, at
// the path it was asked for, within TTL. Redeeming it yields the token it was
// issued to, and the caller authenticates that token as it would any other: a
// token revoked in between opens nothing.
//
// Redis holds the token encrypted under a key derived from the ticket, filed
// under a digest of the ticket, so reading Redis yields neither.
package wsticket

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// TTL is how long a ticket waits to be used.
	TTL = 30 * time.Second
	// MaxPath bounds the path a ticket is asked for.
	MaxPath = 512

	subprotocolPrefix = "ticket."
	keyPrefix         = "ws_ticket:"
)

var (
	// ErrInvalid is a ticket that is unknown, used, expired or for another path.
	ErrInvalid = errors.New("the WebSocket ticket is not valid")
	// ErrUnavailable means tickets cannot be stored or read right now.
	ErrUnavailable = errors.New("WebSocket tickets are unavailable")
)

// Offered returns the ticket subprotocol a handshake offers, which the server
// has to echo for a browser to accept the upgrade, and the ticket in it. Both
// are empty when the handshake offers none.
func Offered(header string) (subprotocol, ticket string) {
	for _, p := range strings.Split(header, ",") {
		p = strings.TrimSpace(p)
		if t, ok := strings.CutPrefix(p, subprotocolPrefix); ok && t != "" {
			return p, t
		}
	}
	return "", ""
}

// Issue makes a ticket that opens path once with token.
func Issue(ctx context.Context, rdb *redis.Client, token, path string) (string, error) {
	if rdb == nil {
		return "", ErrUnavailable
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	aead, err := sealer(ticket)
	if err != nil {
		return "", err
	}
	// The key is used for this one message, so a fixed nonce is never repeated.
	sealed := aead.Seal(nil, make([]byte, aead.NonceSize()), []byte(token), []byte(path))
	if err := rdb.Set(ctx, redisKey(ticket), sealed, TTL).Err(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ticket, nil
}

// Redeem spends a ticket and returns the token it was issued to. A ticket
// presented at another path is spent too.
func Redeem(ctx context.Context, rdb *redis.Client, ticket, path string) (string, error) {
	if rdb == nil {
		return "", ErrUnavailable
	}
	sealed, err := rdb.GetDel(ctx, redisKey(ticket)).Bytes()
	if errors.Is(err, redis.Nil) {
		return "", ErrInvalid
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	aead, err := sealer(ticket)
	if err != nil {
		return "", err
	}
	token, err := aead.Open(nil, make([]byte, aead.NonceSize()), sealed, []byte(path))
	if err != nil {
		return "", ErrInvalid
	}
	return string(token), nil
}

func redisKey(ticket string) string {
	sum := sha256.Sum256([]byte("name:" + ticket))
	return keyPrefix + hex.EncodeToString(sum[:])
}

func sealer(ticket string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("key:" + ticket))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
