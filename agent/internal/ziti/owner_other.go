//go:build !windows && !(linux && !android) && !(darwin && !ios)

package ziti

import "net"

// sameUser admits every connection on a phone: neither system tells an app who
// opened a loopback connection.
func sameUser(net.Conn) error { return nil }
