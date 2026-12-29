package devicekey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil/tbs"
)

// propertyPlatformHandle is NCRYPT_PCP_PLATFORMHANDLE_PROPERTY: on the
// Platform Crypto Provider its TBS context, on one of its keys the TPM handle
// the key is loaded at in that context.
const propertyPlatformHandle = "PCP_PLATFORMHANDLE"

var procGetProperty = ncrypt.NewProc("NCryptGetProperty")

// platformHandle reads the property from a provider or a key.
func platformHandle(object uintptr) (uint64, error) {
	var buf [8]byte
	var size uint32
	// nosemgrep: go.lang.security.audit.unsafe.use-of-unsafe-block
	r, _, _ := procGetProperty.Call(object, uintptr(unsafe.Pointer(utf16(propertyPlatformHandle))), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&size)), 0)
	if err := status(r); err != nil {
		return 0, err
	}
	switch size {
	case 4:
		return uint64(binary.LittleEndian.Uint32(buf[:4])), nil
	case 8:
		return binary.LittleEndian.Uint64(buf[:]), nil
	}
	return 0, fmt.Errorf("a platform handle of %d bytes", size)
}

// tbsContext sends commands on the provider's own TBS context, where the key's
// handle means the key.
type tbsContext struct{ ctx tbs.Context }

func (t tbsContext) Send(command []byte) ([]byte, error) {
	response := make([]byte, 4096)
	n, err := t.ctx.SubmitCommand(tbs.NormalPriority, command, response)
	if err != nil {
		return nil, err
	}
	return response[:n], nil
}

// TPMObject implements TPMHeld.
func (k *ncryptKey) TPMObject() (transport.TPM, tpm2.TPMHandle, error) {
	if k.kind != KindTPM {
		return nil, 0, errors.New("this key is not in the TPM")
	}
	ctx, err := platformHandle(k.prov)
	if err != nil {
		return nil, 0, fmt.Errorf("the provider's TPM context: %w", err)
	}
	handle, err := platformHandle(k.key)
	if err != nil {
		return nil, 0, fmt.Errorf("the key's TPM handle: %w", err)
	}
	return tbsContext{ctx: tbs.Context(ctx)}, tpm2.TPMHandle(handle), nil //nolint:gosec // a TPM handle is 32 bits
}
