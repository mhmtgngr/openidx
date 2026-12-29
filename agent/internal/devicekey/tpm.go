package devicekey

import (
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TPMHeld is a Key whose private half is inside a TPM 2.0 that this process
// can talk to, so that the TPM can certify it. Only the Windows key in the
// Platform Crypto Provider is one. A key file, and a key in the software
// store, are not: an existing device key is never replaced to make it one.
type TPMHeld interface {
	// TPMObject returns the connection the key's handle is valid on, and the
	// handle. Both are the key's: the caller closes neither.
	TPMObject() (transport.TPM, tpm2.TPMHandle, error)
}
