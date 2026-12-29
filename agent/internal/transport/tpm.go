package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// The two requests of a TPM attestation (internal/access/agent_tpm.go). Both
// are signed with the device key.

// TPMChallengeRequest opens an attestation, or says in Unavailable why there
// is none.
type TPMChallengeRequest struct {
	Unavailable   string `json:"unavailable,omitempty"`
	EKCertificate string `json:"ek_certificate,omitempty"`
	EKPublic      string `json:"ek_public,omitempty"`
	AKPublic      string `json:"ak_public,omitempty"`
}

// TPMChallengeResponse is the server's credential and nonce.
type TPMChallengeResponse struct {
	ChallengeID     string `json:"challenge_id,omitempty"`
	CredentialBlob  string `json:"credential_blob,omitempty"`
	EncryptedSecret string `json:"encrypted_secret,omitempty"`
	Nonce           string `json:"nonce,omitempty"`
}

// TPMProofRequest answers a challenge.
type TPMProofRequest struct {
	ChallengeID     string `json:"challenge_id"`
	ActivatedSecret string `json:"activated_secret"`
	KeyPublic       string `json:"key_public"`
	CertifyInfo     string `json:"certify_info"`
	Signature       string `json:"signature"`
}

// TPMProofResponse is what the server recorded.
type TPMProofResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ErrTPMUnsupported is a server that does not take attestations.
var ErrTPMUnsupported = errors.New("the server does not take TPM attestations")

// TPMChallenge posts to /agent/tpm/challenge.
func (c *Client) TPMChallenge(in TPMChallengeRequest, signer RequestSigner) (*TPMChallengeResponse, error) {
	var out TPMChallengeResponse
	return &out, c.postSigned("/api/v1/access/agent/tpm/challenge", in, &out, signer)
}

// TPMProof posts to /agent/tpm/proof.
func (c *Client) TPMProof(in TPMProofRequest, signer RequestSigner) (*TPMProofResponse, error) {
	var out TPMProofResponse
	return &out, c.postSigned("/api/v1/access/agent/tpm/proof", in, &out, signer)
}

// postSigned posts in as JSON with the agent's credential and signature, and
// reads at most 64 KiB of the answer into out.
func (c *Client) postSigned(path string, in, out any, signer RequestSigner) error {
	if signer == nil {
		return errors.New("a TPM attestation needs the device key to sign with")
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	u, err := url.JoinPath(c.baseURL, path)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.authToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", c.agentID)
	if err := sign(req, signer, body); err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("tpm attestation: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed:
		return ErrTPMUnsupported
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("tpm attestation: server answered %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}
