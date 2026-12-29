package access

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"
)

// What the server checks of a TPM 2.0 attestation (agent_tpm.go). Everything
// here comes from the device and is read as hostile: each value has a size
// bound, and a structure must be exactly its own encoding.

const (
	// agentTPMCertifyDomain must equal tpmattest.certifyDomain in the agent.
	agentTPMCertifyDomain = "openidx-tpm-certify/v1"

	maxTPMStructure  = 1024
	maxEKCertificate = 4096
	maxEKRootsPEM    = 128 << 10
	maxEKRootCerts   = 64
)

// decodeBounded decodes base64 of at most max bytes, and refuses an empty value.
func decodeBounded(s string, max int) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(max) {
		return nil, errors.New("too long")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("not base64")
	}
	if len(b) == 0 || len(b) > max {
		return nil, errors.New("empty or too long")
	}
	return b, nil
}

// unmarshalTPM reads one TPM structure that fills raw exactly.
func unmarshalTPM[T tpm2.Marshallable, P interface {
	*T
	tpm2.Unmarshallable
}](raw []byte) (out *T, err error) {
	defer func() {
		if recover() != nil {
			out, err = nil, errors.New("not a TPM structure")
		}
	}()
	out, err = tpm2.Unmarshal[T, P](raw)
	if err != nil {
		return nil, errors.New("not a TPM structure")
	}
	if !bytes.Equal(tpm2.Marshal(*out), raw) {
		return nil, errors.New("not a TPM structure")
	}
	return out, nil
}

// eccP256Key is the public key of a TPM ECC P-256 object.
func eccP256Key(pub *tpm2.TPMTPublic) (*ecdsa.PublicKey, error) {
	if pub.Type != tpm2.TPMAlgECC || pub.NameAlg != tpm2.TPMAlgSHA256 {
		return nil, errors.New("not an ECC key with a SHA-256 name")
	}
	parms, err := pub.Parameters.ECCDetail()
	if err != nil || parms.CurveID != tpm2.TPMECCNistP256 {
		return nil, errors.New("not a P-256 key")
	}
	point, err := pub.Unique.ECC()
	if err != nil || len(point.X.Buffer) > 32 || len(point.Y.Buffer) > 32 {
		return nil, errors.New("not a P-256 point")
	}
	raw := make([]byte, 65)
	raw[0] = 4
	new(big.Int).SetBytes(point.X.Buffer).FillBytes(raw[1:33])
	new(big.Int).SetBytes(point.Y.Buffer).FillBytes(raw[33:])
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

// parseAttestationKey accepts only a key whose signature over an attestation
// means something: one the TPM made, that cannot leave it, and that is
// restricted, so it signs nothing that claims to come from the TPM unless the
// TPM wrote it.
func parseAttestationKey(raw []byte) (*tpm2.TPMTPublic, *ecdsa.PublicKey, error) {
	pub, err := unmarshalTPM[tpm2.TPMTPublic](raw)
	if err != nil {
		return nil, nil, err
	}
	a := pub.ObjectAttributes
	if !a.Restricted || !a.SignEncrypt || a.Decrypt || !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin {
		return nil, nil, errors.New("not a restricted signing key bound to its TPM")
	}
	key, err := eccP256Key(pub)
	if err != nil {
		return nil, nil, err
	}
	return pub, key, nil
}

// ekPublicArea places the endorsement key's public half in the TCG reference
// template, which is what a credential is made to.
func ekPublicArea(key crypto.PublicKey) (*tpm2.TPMTPublic, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() != 2048 || k.E != 65537 {
			return nil, errors.New("not an RSA 2048 endorsement key")
		}
		p := tpm2.RSAEKTemplate
		p.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: k.N.Bytes()})
		return &p, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("not a P-256 endorsement key")
		}
		raw, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		p := tpm2.ECCEKTemplate
		p.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: raw[1:33]},
			Y: tpm2.TPM2BECCParameter{Buffer: raw[33:]},
		})
		return &p, nil
	}
	return nil, errors.New("unsupported endorsement key type")
}

// makeTPMCredential wraps secret so that only a TPM holding the private half
// of the endorsement key, with the attestation key loaded, can read it.
func makeTPMCredential(random io.Reader, ek crypto.PublicKey, ak *tpm2.TPMTPublic, secret []byte) (blob, encrypted []byte, err error) {
	area, err := ekPublicArea(ek)
	if err != nil {
		return nil, nil, err
	}
	encapsulation, err := tpm2.ImportEncapsulationKey(area)
	if err != nil {
		return nil, nil, err
	}
	name, err := tpm2.ObjectName(ak)
	if err != nil {
		return nil, nil, err
	}
	return tpm2.CreateCredential(random, encapsulation, name.Buffer, secret)
}

// tpmCertifyData is what a certification must carry: the server's nonce, bound
// to the device it was given to.
func tpmCertifyData(agentID, nonce string) []byte {
	sum := sha256.Sum256([]byte(agentTPMCertifyDomain + "\n" + agentID + "\n" + nonce + "\n"))
	return sum[:]
}

// verifyKeyCertification checks that the attestation key's TPM certified that
// it holds deviceKey, for this challenge. It returns the reason when it did
// not.
func verifyKeyCertification(ak, deviceKey *ecdsa.PublicKey, extraData, keyPublic, certifyInfo, signature []byte) (string, error) {
	digest := sha256.Sum256(certifyInfo)
	if !ecdsa.VerifyASN1(ak, digest[:], signature) {
		return tpmReasonProofInvalid, errors.New("the certification is not signed by the attestation key")
	}
	attest, err := unmarshalTPM[tpm2.TPMSAttest](certifyInfo)
	if err != nil {
		return tpmReasonProofInvalid, err
	}
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestCertify {
		return tpmReasonProofInvalid, errors.New("not a TPM key certification")
	}
	if !bytes.Equal(attest.ExtraData.Buffer, extraData) {
		return tpmReasonProofInvalid, errors.New("the certification is not for this challenge")
	}
	certified, err := attest.Attested.Certify()
	if err != nil {
		return tpmReasonProofInvalid, err
	}
	pub, err := unmarshalTPM[tpm2.TPMTPublic](keyPublic)
	if err != nil {
		return tpmReasonProofInvalid, err
	}
	name, err := tpm2.ObjectName(pub)
	if err != nil || !bytes.Equal(certified.Name.Buffer, name.Buffer) {
		return tpmReasonProofInvalid, errors.New("the certification names another key")
	}
	a := pub.ObjectAttributes
	if !a.FixedTPM || !a.SensitiveDataOrigin || !a.SignEncrypt {
		return tpmReasonKeyAttributes, errors.New("the certified key was not made inside the TPM to stay there")
	}
	held, err := eccP256Key(pub)
	if err != nil || deviceKey == nil || !held.Equal(deviceKey) {
		return tpmReasonKeyMismatch, errors.New("the certified key is not this device's key")
	}
	return "", nil
}

// parseEKCertificate reads an endorsement key certificate. A TPM's storage may
// pad it, so bytes after the certificate are dropped.
func parseEKCertificate(raw []byte) (*x509.Certificate, error) {
	var v asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &v); err != nil {
		return nil, errors.New("not a certificate")
	}
	return x509.ParseCertificate(v.FullBytes)
}

// ekRoots are the TPM manufacturer certificates an organization trusts.
type ekRoots struct {
	roots, intermediates *x509.CertPool
	count                int
}

// parseEKRoots reads the administrator's PEM bundle. Self-issued certificates
// are roots, the rest intermediates. An empty bundle is no roots and no error.
func parseEKRoots(bundle string) (ekRoots, error) {
	out := ekRoots{roots: x509.NewCertPool(), intermediates: x509.NewCertPool()}
	if len(bundle) > maxEKRootsPEM {
		return ekRoots{}, errors.New("the bundle is too large")
	}
	rest := bytes.TrimSpace([]byte(bundle))
	if len(rest) == 0 {
		return out, nil
	}
	selfIssued := 0
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return ekRoots{}, errors.New("the bundle must hold PEM certificates and nothing else")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ekRoots{}, fmt.Errorf("certificate %d cannot be read", out.count+1)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return ekRoots{}, fmt.Errorf("certificate %d is not a certificate authority", out.count+1)
		}
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			out.roots.AddCert(cert)
			selfIssued++
		} else {
			out.intermediates.AddCert(cert)
		}
		if out.count++; out.count > maxEKRootCerts {
			return ekRoots{}, errors.New("too many certificates")
		}
		rest = bytes.TrimSpace(next)
	}
	if selfIssued == 0 {
		return ekRoots{}, errors.New("the bundle has no root certificate")
	}
	return out, nil
}

// oidSubjectAltName: an endorsement certificate names the TPM in a critical
// directory name, which crypto/x509 does not read and would refuse.
var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// oidEKCertificate is tcg-kp-EKCertificate, the extended key usage of an
// endorsement key certificate.
var oidEKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

// verifyEKCertificate checks a certificate against the trusted roots. It must
// be issued as an endorsement certificate: an authority in the bundle may
// issue others, for keys that are in no TPM.
func verifyEKCertificate(cert *x509.Certificate, roots ekRoots) error {
	if roots.count == 0 {
		return errors.New("no trusted roots")
	}
	if cert.IsCA {
		return errors.New("an endorsement certificate is not an authority")
	}
	if !slices.ContainsFunc(cert.UnknownExtKeyUsage, oidEKCertificate.Equal) {
		return errors.New("not an endorsement key certificate")
	}
	var unhandled []asn1.ObjectIdentifier
	for _, oid := range cert.UnhandledCriticalExtensions {
		if !oid.Equal(oidSubjectAltName) {
			unhandled = append(unhandled, oid)
		}
	}
	leaf := *cert
	leaf.UnhandledCriticalExtensions = unhandled
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots.roots, Intermediates: roots.intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}
