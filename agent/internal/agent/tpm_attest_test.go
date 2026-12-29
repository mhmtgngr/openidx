//go:build linux && cgo

package agent

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/tpmattest"
	agenttransport "github.com/openidx/openidx/agent/internal/transport"
)

// simDeviceKey is a device key inside a simulated TPM, as the Windows key in
// the Platform Crypto Provider is inside a real one.
type simDeviceKey struct {
	dev    transport.TPM
	handle tpm2.NamedHandle
	pub    *ecdsa.PublicKey
}

func (k *simDeviceKey) Public() *ecdsa.PublicKey { return k.pub }
func (k *simDeviceKey) Kind() string             { return devicekey.KindTPM }
func (k *simDeviceKey) Close()                   {}
func (k *simDeviceKey) TPMObject() (transport.TPM, tpm2.TPMHandle, error) {
	return k.dev, k.handle.Handle, nil
}
func (k *simDeviceKey) Sign(digest []byte) ([]byte, error) {
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: k.handle.Handle, Name: k.handle.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:     tpm2.TPM2BDigest{Buffer: digest},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(k.dev)
	if err != nil {
		return nil, err
	}
	ec, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(ec.SignatureR.Buffer), new(big.Int).SetBytes(ec.SignatureS.Buffer)})
}

func newSimDeviceKey(t *testing.T) *simDeviceKey {
	t.Helper()
	dev, err := simulator.OpenSimulator()
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	rsp, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
	})}.Execute(dev)
	require.NoError(t, err)
	area, err := rsp.OutPublic.Contents()
	require.NoError(t, err)
	pub, err := tpm2.Pub(*area)
	require.NoError(t, err)
	return &simDeviceKey{dev: dev, handle: tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name},
		pub: pub.(*ecdsa.PublicKey)}
}

// fakeTPMServer does what the server does with an attestation, enough to tell
// a right answer of the agent's from a wrong one.
type fakeTPMServer struct {
	t        *testing.T
	secret   []byte
	ak       *tpm2.TPMTPublic
	requests []agenttransport.TPMChallengeRequest
	proven   bool
}

func (f *fakeTPMServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	assert.NotEmpty(f.t, r.Header.Get(devicekey.HeaderSignature), "unsigned %s", r.URL.Path)
	decode := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		assert.NoError(f.t, err)
		return b
	}
	switch r.URL.Path {
	case "/api/v1/access/agent/tpm/challenge":
		var req agenttransport.TPMChallengeRequest
		assert.NoError(f.t, json.NewDecoder(r.Body).Decode(&req))
		f.requests = append(f.requests, req)
		if req.Unavailable != "" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		ak, err := tpm2.Unmarshal[tpm2.TPMTPublic](decode(req.AKPublic))
		require.NoError(f.t, err)
		f.ak = ak
		ek, err := x509.ParsePKIXPublicKey(decode(req.EKPublic))
		require.NoError(f.t, err)
		point, err := ek.(*ecdsa.PublicKey).Bytes()
		require.NoError(f.t, err)
		area := tpm2.ECCEKTemplate
		area.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: point[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: point[33:]}})
		enc, err := tpm2.ImportEncapsulationKey(&area)
		require.NoError(f.t, err)
		name, err := tpm2.ObjectName(ak)
		require.NoError(f.t, err)
		f.secret = []byte("0123456789abcdef0123456789abcdef")
		blob, encrypted, err := tpm2.CreateCredential(rand.Reader, enc, name.Buffer, f.secret)
		require.NoError(f.t, err)
		_ = json.NewEncoder(w).Encode(agenttransport.TPMChallengeResponse{ChallengeID: "c1", Nonce: "nonce-1",
			CredentialBlob:  base64.StdEncoding.EncodeToString(blob),
			EncryptedSecret: base64.StdEncoding.EncodeToString(encrypted)})
	case "/api/v1/access/agent/tpm/proof":
		var req agenttransport.TPMProofRequest
		assert.NoError(f.t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(f.t, f.secret, decode(req.ActivatedSecret))
		pub, err := tpm2.Pub(*f.ak)
		require.NoError(f.t, err)
		info := decode(req.CertifyInfo)
		sum := sha256.Sum256(info)
		assert.True(f.t, ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), sum[:], decode(req.Signature)), "certification signature")
		attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](info)
		require.NoError(f.t, err)
		assert.Equal(f.t, tpmattest.CertifyData("agent-1", "nonce-1"), attest.ExtraData.Buffer)
		certified, err := attest.Attested.Certify()
		require.NoError(f.t, err)
		key, err := tpm2.Unmarshal[tpm2.TPMTPublic](decode(req.KeyPublic))
		require.NoError(f.t, err)
		name, err := tpm2.ObjectName(key)
		require.NoError(f.t, err)
		assert.Equal(f.t, name.Buffer, certified.Name.Buffer)
		f.proven = true
		_, _ = w.Write([]byte(`{"status":"unverified","reason":"no_trusted_roots"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestAttestTPM(t *testing.T) {
	key := newSimDeviceKey(t)
	f := &fakeTPMServer{t: t}
	srv := httptest.NewServer(f)
	defer srv.Close()
	client := agenttransport.NewClient(srv.URL, "credential", "agent-1")

	got, err := attestTPM(client, devicekey.Signer{Key: key, AgentID: "agent-1"}, key, "agent-1")
	require.NoError(t, err)
	assert.Equal(t, "unverified (no_trusted_roots)", got)
	assert.True(t, f.proven)
	require.Len(t, f.requests, 1)
	assert.Empty(t, f.requests[0].EKCertificate, "the simulator has no certificate")

	// Twice over: the keys of the first run were flushed.
	_, err = attestTPM(client, devicekey.Signer{Key: key, AgentID: "agent-1"}, key, "agent-1")
	require.NoError(t, err)
}

// A key that is not in a TPM is never presented as one, whether or not the
// machine has a TPM.
func TestAttestTPMWithoutATPMKey(t *testing.T) {
	f := &fakeTPMServer{t: t}
	srv := httptest.NewServer(f)
	defer srv.Close()
	client := agenttransport.NewClient(srv.URL, "credential", "agent-1")
	key, err := devicekey.OpenOrCreate(t.TempDir())
	require.NoError(t, err)
	old := openTPM
	t.Cleanup(func() { openTPM = old })

	for _, tc := range []struct {
		want string
		open func() (transport.TPMCloser, error)
	}{
		{tpmUnavailableNoTPM, func() (transport.TPMCloser, error) { return nil, assert.AnError }},
		{tpmUnavailableKeyNotInTPM, simulator.OpenSimulator},
		// A TPM this account may not open is still a TPM without the key.
		{tpmUnavailableKeyNotInTPM, func() (transport.TPMCloser, error) {
			return nil, &fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.EACCES}
		}},
	} {
		want := tc.want
		openTPM = tc.open
		got, err := attestTPM(client, devicekey.Signer{Key: key, AgentID: "agent-1"}, key, "agent-1")
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, agenttransport.TPMChallengeRequest{Unavailable: want}, f.requests[len(f.requests)-1])
	}
	assert.False(t, f.proven)

	// An older server answers 404, and that is said as such.
	old404 := httptest.NewServer(http.NotFoundHandler())
	defer old404.Close()
	_, err = attestTPM(agenttransport.NewClient(old404.URL, "credential", "agent-1"),
		devicekey.Signer{Key: key, AgentID: "agent-1"}, key, "agent-1")
	assert.ErrorIs(t, err, agenttransport.ErrTPMUnsupported)
}
