//go:build !windows

package overlaypipe

import (
	"errors"
	"net"
)

// Dial is for Windows only: elsewhere the program that needs the overlay runs
// as the user that owns the key.
func Dial(string) (net.Conn, error) {
	return nil, errors.New("the overlay key is readable only by another account")
}

// Sign is for Windows only, for the same reason.
func Sign(string, string, []byte) (timestamp, signature string, err error) {
	return "", "", errors.New("the device key is readable only by another account")
}
