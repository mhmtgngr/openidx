package oauth

import (
	"context"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/orgctx"
)

func TestClientSecretsAreStoredAsDigests(t *testing.T) {
	h := newTokenHarness(t)
	org := h.seedOrg("secret-hash")
	ctx := orgctx.With(context.Background(), org)
	stored := func(id string) string {
		return h.scalar(`SELECT client_secret FROM oauth_clients WHERE client_id = $1`, id)
	}
	accepts := func(id, secret string) bool {
		t.Helper()
		c, err := h.issuer.GetClient(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return c.secretAccepted(secret)
	}

	// A row from before, then the job.
	old := "old-client-" + h.suffix
	h.exec(`INSERT INTO oauth_clients (client_id, client_secret, name, type, org_id)
		VALUES ($1, 'before-digests', $1, 'confidential', $2::uuid)`, old, org.ID)
	if !accepts(old, "before-digests") || accepts(old, "wrong") {
		t.Fatal("a secret stored as it is: the right one must work and a wrong one must not")
	}
	if _, err := h.issuer.hashClientSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	digest := stored(old)
	if digest != storedClientSecret("before-digests") {
		t.Fatalf("the job stored %q", digest)
	}
	if !accepts(old, "before-digests") || accepts(old, "wrong") {
		t.Error("after the job: the right secret must work and a wrong one must not")
	}
	if accepts(old, digest) {
		t.Error("the stored digest itself is accepted as the secret")
	}
	if _, err := h.issuer.hashClientSecrets(ctx); err != nil || stored(old) != digest {
		t.Errorf("a second run changed the digest (%v)", err)
	}

	// A client made now.
	fresh := &OAuthClient{ID: h.scalar(`SELECT gen_random_uuid()::text`), ClientID: "new-client-" + h.suffix,
		ClientSecret: "made-now", Name: "new", Type: "confidential"}
	if err := h.issuer.CreateClient(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored(fresh.ClientID), hashedSecretTag) || !accepts(fresh.ClientID, "made-now") {
		t.Error("a new client's secret must be stored as a digest and work")
	}
	if fresh.ClientSecret != "made-now" {
		t.Error("the caller that shows the secret once no longer has it")
	}
}
