package agent

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/tpmattest"
	"github.com/openidx/openidx/agent/internal/transport"
)

// tpmAttestEvery is how often a running agent attests again, and how long it
// waits after a failure.
const tpmAttestEvery = 24 * time.Hour

// openTPM opens the machine's TPM. A variable so tests choose it.
var openTPM = tpmattest.Open

// Why there is nothing to attest, as the server records it.
const (
	tpmUnavailableNoTPM       = "no_tpm"
	tpmUnavailableKeyNotInTPM = "key_not_in_tpm"
	tpmUnavailableError       = "tpm_error"
)

// attestDeviceKey shows the server that the device key is in the TPM, or says
// why it cannot. The server only records the answer, so a failure here
// changes nothing else the agent does.
func (a *Agent) attestDeviceKey() {
	if a.deviceKey == nil || !a.config.DeviceKeyBound || time.Since(a.lastTPMAttest) < tpmAttestEvery {
		return
	}
	a.lastTPMAttest = time.Now()
	client := transport.NewClient(a.config.ServerURL, a.config.AuthToken, a.config.AgentID)
	signer := devicekey.Signer{Key: a.deviceKey, AgentID: a.config.AgentID}
	result, err := attestTPM(client, signer, a.deviceKey, a.config.AgentID)
	switch {
	case errors.Is(err, transport.ErrTPMUnsupported):
		a.logger.Debug("the server does not take TPM attestations")
	case err != nil:
		a.logger.Warn("TPM attestation failed; nothing else depends on it", zap.Error(err))
	default:
		a.logger.Info("TPM attestation recorded", zap.String("result", result))
	}
}

// attestTPM runs one attestation and returns what was recorded.
func attestTPM(client *transport.Client, signer transport.RequestSigner, key devicekey.Key, agentID string) (string, error) {
	unavailable := func(reason string, cause error) (string, error) {
		if _, err := client.TPMChallenge(transport.TPMChallengeRequest{Unavailable: reason}, signer); err != nil {
			return "", err
		}
		return reason, cause
	}
	held, ok := key.(devicekey.TPMHeld)
	if !ok || key.Kind() != devicekey.KindTPM {
		dev, err := openTPM()
		if errors.Is(err, fs.ErrPermission) {
			// There is a TPM; the packaged Linux service may not use it.
			return unavailable(tpmUnavailableKeyNotInTPM, nil)
		}
		if err != nil {
			return unavailable(tpmUnavailableNoTPM, nil)
		}
		_ = dev.Close()
		return unavailable(tpmUnavailableKeyNotInTPM, nil)
	}
	dev, handle, err := held.TPMObject()
	if err != nil {
		return unavailable(tpmUnavailableError, err)
	}
	attester, err := tpmattest.New(dev)
	if err != nil {
		return unavailable(tpmUnavailableError, err)
	}
	defer attester.Close()

	encode := base64.StdEncoding.EncodeToString
	req := transport.TPMChallengeRequest{AKPublic: encode(attester.AKPublic)}
	if attester.EKCertificate != nil {
		req.EKCertificate = encode(attester.EKCertificate)
	} else {
		req.EKPublic = encode(attester.EKPublic)
	}
	challenge, err := client.TPMChallenge(req, signer)
	if err != nil {
		return "", err
	}
	blob, err := base64.StdEncoding.DecodeString(challenge.CredentialBlob)
	if err != nil {
		return "", fmt.Errorf("the server's credential: %w", err)
	}
	encrypted, err := base64.StdEncoding.DecodeString(challenge.EncryptedSecret)
	if err != nil {
		return "", fmt.Errorf("the server's credential: %w", err)
	}
	secret, err := attester.Activate(blob, encrypted)
	if err != nil {
		return unavailable(tpmUnavailableError, err)
	}
	cert, err := attester.Certify(handle, tpmattest.CertifyData(agentID, challenge.Nonce))
	if err != nil {
		return unavailable(tpmUnavailableError, err)
	}
	proof, err := client.TPMProof(transport.TPMProofRequest{
		ChallengeID:     challenge.ChallengeID,
		ActivatedSecret: encode(secret),
		KeyPublic:       encode(cert.KeyPublic),
		CertifyInfo:     encode(cert.CertifyInfo),
		Signature:       encode(cert.Signature),
	}, signer)
	if err != nil {
		return "", err
	}
	if proof.Reason != "" {
		return proof.Status + " (" + proof.Reason + ")", nil
	}
	return proof.Status, nil
}
