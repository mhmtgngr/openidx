//go:build linux && cgo

package tpmattest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// storeNV writes value to an NV index, padded as a manufacturer may.
func storeNV(t *testing.T, dev transport.TPM, index tpm2.TPMHandle, value []byte) {
	t.Helper()
	value = append(append([]byte{}, value...), make([]byte, 40)...)
	public := tpm2.TPMSNVPublic{NVIndex: index, NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, AuthRead: true, NoDA: true},
		DataSize:   uint16(len(value))}
	_, err := tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(public)}.Execute(dev)
	require.NoError(t, err)
	for off := 0; off < len(value); off += nvChunk {
		read, err := tpm2.NVReadPublic{NVIndex: index}.Execute(dev)
		require.NoError(t, err)
		_, err = tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner,
			NVIndex: tpm2.NamedHandle{Handle: index, Name: read.NVName},
			Data:    tpm2.TPM2BMaxNVBuffer{Buffer: value[off:min(off+nvChunk, len(value))]},
			Offset:  uint16(off)}.Execute(dev)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		read, err := tpm2.NVReadPublic{NVIndex: index}.Execute(dev)
		require.NoError(t, err)
		_, err = tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner,
			NVIndex: tpm2.NamedHandle{Handle: index, Name: read.NVName}}.Execute(dev)
		require.NoError(t, err)
	})
}

func certificateFor(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	return der
}

// A stored certificate is presented when it is for this TPM's endorsement
// key. One that is not, or cannot be read, is left out.
func TestEndorsementCertificate(t *testing.T) {
	dev, err := simulator.OpenSimulator()
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	var probe Attester
	probe.dev = dev
	keyOf := func(template tpm2.TPMTPublic) crypto.PublicKey {
		h, area, err := probe.primary(template)
		require.NoError(t, err)
		probe.flush(h)
		pub, err := tpm2.Pub(*area)
		require.NoError(t, err)
		return pub
	}
	rsaCert := certificateFor(t, keyOf(tpm2.RSAEKTemplate))
	eccCert := certificateFor(t, keyOf(tpm2.ECCEKTemplate))
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name           string
		rsa, ecc, want []byte
	}{
		{"none", nil, nil, nil},
		{"rsa", rsaCert, eccCert, rsaCert},
		{"ecc", nil, eccCert, eccCert},
		{"rsa unreadable", []byte("not a certificate"), eccCert, eccCert},
		{"for another key", nil, certificateFor(t, &other.PublicKey), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rsa != nil {
				storeNV(t, dev, nvEKCertRSA, tc.rsa)
			}
			if tc.ecc != nil {
				storeNV(t, dev, nvEKCertECC, tc.ecc)
			}
			// More rounds than the TPM has object slots: nothing is left loaded.
			for range 4 {
				a, err := New(dev)
				require.NoError(t, err)
				assert.Equal(t, tc.want, a.EKCertificate)
				assert.NotEmpty(t, a.EKPublic)
				a.Close()
			}
		})
	}
}
