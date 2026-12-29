package tpmattest

import (
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/windowstpm"
)

// Open opens the machine's TPM 2.0 through TBS.
func Open() (transport.TPMCloser, error) { return windowstpm.Open() }
