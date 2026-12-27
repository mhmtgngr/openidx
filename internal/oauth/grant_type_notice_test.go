package oauth

import (
	"context"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestAnUnregisteredGrantIsReportedOnce(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	client := &OAuthClient{ClientID: "app", GrantTypes: []string{"authorization_code"}}
	svc := newLoginUITestService(t, "", client)
	svc.logger = zap.New(core)
	for range 2 {
		svc.noteUnregisteredGrant(context.Background(), "app", "authorization_code")
		svc.noteUnregisteredGrant(context.Background(), "app", "client_credentials")
		svc.noteUnregisteredGrant(context.Background(), "", "client_credentials")
	}
	if n := logs.Len(); n != 1 || logs.All()[0].ContextMap()["grant_type"] != "client_credentials" {
		t.Fatalf("%d warnings: %v", n, logs.All())
	}
	if !grantRegistered(nil, "authorization_code") || grantRegistered(nil, "client_credentials") {
		t.Error("a client that names no grant type has authorization_code only")
	}
}
