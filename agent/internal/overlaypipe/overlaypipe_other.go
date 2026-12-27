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
