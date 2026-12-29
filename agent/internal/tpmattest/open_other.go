//go:build !linux && !windows

package tpmattest

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// Open reports that this platform's TPM is not used.
func Open() (transport.TPMCloser, error) { return nil, errors.New("no TPM on this platform") }
