package access

import "io"

// activityBody is a request body that reports each read that returned data. A
// body that stops moving reports nothing, and is ended by the application
// chain's idle bound (appIdleIOTimeout, apphost_limits.go).
type activityBody struct {
	io.ReadCloser
	onData func()
}

func (b *activityBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.onData()
	}
	return n, err
}
