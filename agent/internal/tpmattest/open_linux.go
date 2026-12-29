package tpmattest

import (
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Open opens the machine's TPM 2.0 through the kernel's resource manager. It
// fails when there is none, or this process may not use it.
func Open() (transport.TPMCloser, error) { return linuxtpm.Open("/dev/tpmrm0") }
