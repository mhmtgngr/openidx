package oauth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/stretchr/testify/require"
)

type sha1Keys struct {
	key  *rsa.PrivateKey
	cert []byte
}

func (k sha1Keys) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return k.key, k.cert, nil }

func TestASAMLMessageSignedWithSHA1IsRefused(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	svc := &Service{privateKey: key, publicKey: &key.PublicKey, issuer: "https://idp.example.com"}
	certB64, err := svc.samlSigningCertBase64()
	require.NoError(t, err)
	cert, err := parseSAMLCertificate(certB64)
	require.NoError(t, err)

	check := func(t *testing.T, sha1Based bool, verify func(allowSHA1 bool) error) {
		t.Helper()
		require.NoError(t, verify(true), "with SAML_ALLOW_SHA1")
		if err := verify(false); errors.Is(err, errSAMLSHA1) != sha1Based || (!sha1Based && err != nil) {
			t.Fatalf("without it: %v", err)
		}
	}

	for name, alg := range map[string]struct {
		hash crypto.Hash
		sha1 bool
	}{"SHA-1": {crypto.SHA1, true}, "SHA-256": {crypto.SHA256, false}} {
		t.Run("XML "+name, func(t *testing.T) {
			ctx := dsig.NewDefaultSigningContext(sha1Keys{key, cert.Raw})
			ctx.Hash = alg.hash
			ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1"/>`))
			signed, err := ctx.SignEnveloped(doc.Root())
			require.NoError(t, err)
			check(t, alg.sha1, func(allow bool) error { return verifyEnvelopedRootSignature(signed, cert, allow) })
		})
	}

	t.Run("query", func(t *testing.T) {
		signed := "SAMLRequest=abc&SigAlg=" + url.QueryEscape("http://www.w3.org/2000/09/xmldsig#rsa-sha1")
		digest := sha1.Sum([]byte(signed))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest[:])
		require.NoError(t, err)
		query := signed + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
		check(t, true, func(allow bool) error { return verifyRedirectBindingSignature(query, "SAMLRequest", cert, allow) })
	})
}
