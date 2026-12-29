// Package tpmattest is what the agent asks of a TPM 2.0 to show the server
// that the device key is in it: the endorsement key and its certificate, an
// attestation key, the opening of the server's credential
// (TPM2_ActivateCredential) and the certification of the device key
// (TPM2_Certify). The server records the result; it refuses nothing on it.
package tpmattest

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// NV indexes of the endorsement key certificates (TCG EK Credential Profile).
const (
	nvEKCertRSA = tpm2.TPMHandle(0x01C00002)
	nvEKCertECC = tpm2.TPMHandle(0x01C0000A)

	maxCertificate = 4096
	nvChunk        = 512
)

// certifyDomain must equal agentTPMCertifyDomain in the server.
const certifyDomain = "openidx-tpm-certify/v1"

// CertifyData is the qualifying data a certification carries.
func CertifyData(agentID, nonce string) []byte {
	sum := sha256.Sum256([]byte(certifyDomain + "\n" + agentID + "\n" + nonce + "\n"))
	return sum[:]
}

var akTemplate = tpm2.TPMTPublic{
	Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, NoDA: true, Restricted: true, SignEncrypt: true},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
	}),
}

// Attester holds the endorsement and attestation keys of one attestation.
// Close flushes them; the TPM itself is the caller's.
type Attester struct {
	dev    transport.TPM
	ek, ak tpm2.NamedHandle

	// EKCertificate is the manufacturer's certificate, DER, or nil.
	EKCertificate []byte
	// EKPublic is the endorsement key, PKIX DER.
	EKPublic []byte
	// AKPublic is the attestation key's TPMT_PUBLIC.
	AKPublic []byte
}

// New makes the two keys. Both are primary keys under the endorsement
// hierarchy, derived from the TPM's own seed, so nothing is stored.
func New(dev transport.TPM) (*Attester, error) {
	a := &Attester{dev: dev}
	if err := a.endorsementKey(); err != nil {
		a.Close()
		return nil, fmt.Errorf("endorsement key: %w", err)
	}
	ak, akArea, err := a.primary(akTemplate)
	if err != nil {
		a.Close()
		return nil, fmt.Errorf("attestation key: %w", err)
	}
	a.ak, a.AKPublic = ak, tpm2.Marshal(*akArea)
	return a, nil
}

// endorsementKey makes the endorsement key a stored certificate is for, RSA
// first. A certificate that cannot be read or is for another key would only
// make the attestation fail, so it is left out; without one the key is ECC.
func (a *Attester) endorsementKey() error {
	for _, k := range []struct {
		index    tpm2.TPMHandle
		template tpm2.TPMTPublic
	}{{nvEKCertRSA, tpm2.RSAEKTemplate}, {nvEKCertECC, tpm2.ECCEKTemplate}, {0, tpm2.ECCEKTemplate}} {
		var cert *x509.Certificate
		if k.index != 0 {
			var err error
			if cert, err = x509.ParseCertificate(readCertificate(a.dev, k.index)); err != nil {
				continue
			}
		}
		ek, area, err := a.primary(k.template)
		if err != nil {
			if cert != nil {
				continue
			}
			return err
		}
		a.ek = ek
		pub, err := tpm2.Pub(*area)
		if err != nil {
			return err
		}
		if a.EKPublic, err = x509.MarshalPKIXPublicKey(pub); err != nil {
			return err
		}
		if cert == nil {
			return nil
		}
		if der, err := x509.MarshalPKIXPublicKey(cert.PublicKey); err == nil && bytes.Equal(der, a.EKPublic) {
			a.EKCertificate = cert.Raw
			return nil
		}
		a.flush(ek)
		a.ek = tpm2.NamedHandle{}
	}
	return nil
}

func (a *Attester) primary(template tpm2.TPMTPublic) (tpm2.NamedHandle, *tpm2.TPMTPublic, error) {
	rsp, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(template)}.Execute(a.dev)
	if err != nil {
		return tpm2.NamedHandle{}, nil, err
	}
	h := tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}
	area, err := rsp.OutPublic.Contents()
	if err != nil {
		a.flush(h)
		return tpm2.NamedHandle{}, nil, err
	}
	return h, area, nil
}

func (a *Attester) flush(h tpm2.NamedHandle) {
	if h.Handle != 0 {
		_, _ = tpm2.FlushContext{FlushHandle: h.Handle}.Execute(a.dev)
	}
}

// Close flushes the two keys.
func (a *Attester) Close() {
	a.flush(a.ak)
	a.flush(a.ek)
	a.ak, a.ek = tpm2.NamedHandle{}, tpm2.NamedHandle{}
}

// Activate opens the server's credential. The TPM releases the secret only
// when it holds the endorsement key the credential was made to and the
// attestation key it names.
func (a *Attester) Activate(credentialBlob, encryptedSecret []byte) ([]byte, error) {
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: a.ak.Handle, Name: a.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle: tpm2.AuthHandle{Handle: a.ek.Handle, Name: a.ek.Name,
			Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(dev transport.TPM, s tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
				_, err := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: s, NonceTPM: nonce}.Execute(dev)
				return err
			})},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: credentialBlob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encryptedSecret},
	}.Execute(a.dev)
	if err != nil {
		return nil, fmt.Errorf("activate the credential: %w", err)
	}
	return rsp.CertInfo.Buffer, nil
}

// Certification is the attestation key's statement that the TPM holds a key.
type Certification struct {
	KeyPublic   []byte // TPMT_PUBLIC of the key
	CertifyInfo []byte // TPMS_ATTEST
	Signature   []byte // ASN.1 DER ECDSA over SHA-256 of CertifyInfo
}

// Certify certifies the key loaded at handle, carrying data.
func (a *Attester) Certify(handle tpm2.TPMHandle, data []byte) (*Certification, error) {
	read, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(a.dev)
	if err != nil {
		return nil, fmt.Errorf("read the device key: %w", err)
	}
	area, err := read.OutPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("read the device key: %w", err)
	}
	rsp, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: handle, Name: read.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: a.ak.Handle, Name: a.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: data},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(a.dev)
	if err != nil {
		return nil, fmt.Errorf("certify the device key: %w", err)
	}
	attest, err := rsp.CertifyInfo.Contents()
	if err != nil {
		return nil, fmt.Errorf("certify the device key: %w", err)
	}
	ec, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("certify the device key: %w", err)
	}
	signature, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(ec.SignatureR.Buffer), new(big.Int).SetBytes(ec.SignatureS.Buffer)})
	if err != nil {
		return nil, err
	}
	return &Certification{KeyPublic: tpm2.Marshal(*area), CertifyInfo: tpm2.Marshal(*attest), Signature: signature}, nil
}

// readCertificate reads a certificate from NV storage, or nil when there is
// none that can be read: many TPMs, and most virtual ones, have none.
func readCertificate(dev transport.TPM, index tpm2.TPMHandle) []byte {
	raw, err := readNV(dev, index)
	if err != nil {
		return nil
	}
	// The index may be larger than the certificate.
	var v asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &v); err != nil {
		return nil
	}
	return v.FullBytes
}

func readNV(dev transport.TPM, index tpm2.TPMHandle) ([]byte, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(dev)
	if err != nil {
		return nil, err
	}
	area, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	size := int(area.DataSize)
	if size == 0 || size > maxCertificate {
		return nil, errors.New("not a certificate sized index")
	}
	// The index authorizes its own reading, or the owner does.
	auth := tpm2.AuthHandle{Handle: index, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)}
	if !area.Attributes.AuthRead {
		auth = tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	}
	out := make([]byte, 0, size)
	for len(out) < size {
		rsp, err := tpm2.NVRead{
			AuthHandle: auth,
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Size:       uint16(min(nvChunk, size-len(out))), //nolint:gosec // at most nvChunk
			Offset:     uint16(len(out)),                    //nolint:gosec // below maxCertificate
		}.Execute(dev)
		if err != nil {
			return nil, err
		}
		if len(rsp.Data.Buffer) == 0 {
			return nil, errors.New("the index read back empty")
		}
		out = append(out, rsp.Data.Buffer...)
	}
	return out, nil
}
