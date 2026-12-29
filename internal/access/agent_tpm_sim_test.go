//go:build linux && cgo

package access

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

// A simulated TPM 2.0 (the reference implementation, in process) and what a
// device does with it. The agent's own code for this is in the agent module
// (agent/internal/tpmattest), tested there against the same simulator.

type simTPM struct {
	t        *testing.T
	dev      transport.TPMCloser
	ak       tpm2.NamedHandle
	ekArea   *tpm2.TPMTPublic
	akPublic []byte
}

// simKey is a signing key: in a simulated TPM, or in software.
type simKey struct {
	// tpm and template make a TPM key again when it is used: the simulator
	// holds three objects at a time.
	tpm      *simTPM
	template tpm2.TPMTPublic
	priv     *ecdsa.PrivateKey // a software key
	public   []byte            // TPMT_PUBLIC
}

var testAKTemplate = tpm2.TPMTPublic{
	Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, NoDA: true, Restricted: true, SignEncrypt: true},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
	}),
}

func openSimTPM(t *testing.T) *simTPM {
	t.Helper()
	dev, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("simulator: %v", err)
	}
	s := &simTPM{t: t, dev: dev}
	ek, ekArea := s.primary(tpm2.TPMRHEndorsement, tpm2.ECCEKTemplate)
	s.ekArea = ekArea
	s.flush(ek)
	var akArea *tpm2.TPMTPublic
	s.ak, akArea = s.primary(tpm2.TPMRHEndorsement, testAKTemplate)
	s.akPublic = tpm2.Marshal(*akArea)
	return s
}

func (s *simTPM) flush(h tpm2.NamedHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h.Handle}.Execute(s.dev)
}

func (s *simTPM) close() { _ = s.dev.Close() }

func (s *simTPM) primary(hierarchy tpm2.TPMHandle, template tpm2.TPMTPublic) (tpm2.NamedHandle, *tpm2.TPMTPublic) {
	s.t.Helper()
	rsp, err := tpm2.CreatePrimary{PrimaryHandle: hierarchy, InPublic: tpm2.New2B(template)}.Execute(s.dev)
	if err != nil {
		s.t.Fatalf("create primary: %v", err)
	}
	area, err := rsp.OutPublic.Contents()
	if err != nil {
		s.t.Fatal(err)
	}
	return tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name}, area
}

// createKey makes a device key in the TPM: unrestricted ECDSA P-256, made
// from a random template so that each is another key.
func (s *simTPM) createKey(t *testing.T) *simKey {
	t.Helper()
	template := testAKTemplate
	template.ObjectAttributes.Restricted = false
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	template.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: seed}})
	handle, area := s.primary(tpm2.TPMRHOwner, template)
	s.flush(handle)
	return &simKey{tpm: s, template: template, public: tpm2.Marshal(*area)}
}

func (s *simTPM) ekKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	pub, err := tpm2.Pub(*s.ekArea)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (s *simTPM) ekPKIX(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(s.ekKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (s *simTPM) activate(blob, secret []byte) ([]byte, error) {
	ek, _ := s.primary(tpm2.TPMRHEndorsement, tpm2.ECCEKTemplate)
	defer s.flush(ek)
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: s.ak.Handle, Name: s.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle: tpm2.AuthHandle{Handle: ek.Handle, Name: ek.Name,
			Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(dev transport.TPM, h tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
				_, err := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: h, NonceTPM: nonce}.Execute(dev)
				return err
			})},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: blob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: secret},
	}.Execute(s.dev)
	if err != nil {
		return nil, err
	}
	return rsp.CertInfo.Buffer, nil
}

func ecdsaDER(t *testing.T, sig tpm2.TPMTSignature) []byte {
	t.Helper()
	ec, err := sig.Signature.ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(ec.SignatureR.Buffer), new(big.Int).SetBytes(ec.SignatureS.Buffer)})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (s *simTPM) certify(t *testing.T, key *simKey, extra []byte) (info, signature []byte) {
	t.Helper()
	handle, _ := s.primary(tpm2.TPMRHOwner, key.template)
	defer s.flush(handle)
	rsp, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: handle.Handle, Name: handle.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: s.ak.Handle, Name: s.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: extra},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(s.dev)
	if err != nil {
		t.Fatalf("certify: %v", err)
	}
	attest, err := rsp.CertifyInfo.Contents()
	if err != nil {
		t.Fatal(err)
	}
	return tpm2.Marshal(*attest), ecdsaDER(t, rsp.Signature)
}

// signWithAK asks the TPM to sign data with the attestation key, hashing it
// inside the TPM as a restricted key requires.
func (s *simTPM) signWithAK(data []byte) (tpm2.TPMTSignature, error) {
	hashed, err := tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: data}, HashAlg: tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHEndorsement}.Execute(s.dev)
	if err != nil {
		return tpm2.TPMTSignature{}, err
	}
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: s.ak.Handle, Name: s.ak.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:     hashed.OutHash,
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: hashed.Validation,
	}.Execute(s.dev)
	if err != nil {
		return tpm2.TPMTSignature{}, err
	}
	return rsp.Signature, nil
}

func newSoftwareKey(t *testing.T) *simKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	area := testAKTemplate
	area.ObjectAttributes.Restricted = false
	area.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: raw[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: raw[33:]}})
	return &simKey{public: tpm2.Marshal(area), priv: priv}
}

// sign is an ASN.1 DER ECDSA signature over data's SHA-256, by the software
// key or through the TPM.
func (k *simKey) sign(t *testing.T, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	if k.priv != nil {
		sig, err := ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	s := k.tpm
	handle, _ := s.primary(tpm2.TPMRHOwner, k.template)
	defer s.flush(handle)
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: handle.Handle, Name: handle.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:     tpm2.TPM2BDigest{Buffer: sum[:]},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(s.dev)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return ecdsaDER(t, rsp.Signature)
}

func (k *simKey) publicKeyBase64(t *testing.T) string {
	t.Helper()
	area, err := unmarshalTPM[tpm2.TPMTPublic](k.public)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := eccP256Key(area)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b64(der)
}

// forgeAttest writes by hand what the TPM writes when it certifies a key.
func forgeAttest(t *testing.T, keyPublic, extra []byte) []byte {
	t.Helper()
	area, err := unmarshalTPM[tpm2.TPMTPublic](keyPublic)
	if err != nil {
		t.Fatal(err)
	}
	name, err := tpm2.ObjectName(area)
	if err != nil {
		t.Fatal(err)
	}
	return tpm2.Marshal(tpm2.TPMSAttest{
		Magic: tpm2.TPMGeneratedValue, Type: tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: extra},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{
			Name: *name, QualifiedName: *name}),
	})
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// issueEK issues a certificate shaped like a manufacturer's: no subject, and
// the TPM named in a critical alternative name.
func (ca *testCA) issueEK(t *testing.T, ek crypto.PublicKey) []byte {
	t.Helper()
	return ca.issue(t, ek, []asn1.ObjectIdentifier{oidEKCertificate}, nil)
}

func (ca *testCA) issue(t *testing.T, ek crypto.PublicKey, other []asn1.ObjectIdentifier, known []x509.ExtKeyUsage) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "tpm"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: name}})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageKeyAgreement,
		UnknownExtKeyUsage: other, ExtKeyUsage: known,
		ExtraExtensions: []pkix.Extension{{Id: oidSubjectAltName, Critical: true, Value: san}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, ek, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
