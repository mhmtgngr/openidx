package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// render is a chart with one service whose settings come from every place a
// container can take them from.
func render(gate, sslmode string) string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return `
apiVersion: v1
kind: ConfigMap
metadata: {name: c}
data:
  APP_ENV: production
  STEPUP_GATE: "off"
  BOT_GATE: enforce
  POSTURE_DEVICE_TRUST_GATE: enforce
  PAM_REQUIRE_ZTNA: enforce
  ACCESS_API_REQUIRE_AUTH: "true"
  ADMIN_API_REQUIRE_AUTH: "true"
  CORS_ALLOWED_ORIGINS: https://id.example
  AUDIT_STREAM_ALLOWED_ORIGINS: https://id.example
  OAUTH_ISSUER: https://id.example
  REDIS_TLS_ENABLED: "true"
  ELASTICSEARCH_URL: ""
  ACCESS_PROXY_DOMAIN: id.example
  ACCESS_ASSIGNMENT_ENFORCE: "true"
---
apiVersion: v1
kind: Secret
metadata: {name: s}
data:
  VAULT_KEK: ` + b64(outside["VAULT_KEK"]) + `
stringData:
  DATABASE_URL: postgres://openidx_app:x@db:5432/openidx?sslmode=` + sslmode + `
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: {name: e}
spec:
  target: {name: es}
  data: [{secretKey: DATABASE_BYPASS_URL}, {secretKey: REDIS_URL}, {secretKey: ENCRYPTION_KEY}, {secretKey: ACCESS_SESSION_SECRET}, {secretKey: AUDIT_CHAIN_SECRET}, {secretKey: INTERNAL_SERVICE_TOKEN}, {secretKey: ELASTICSEARCH_USERNAME}, {secretKey: ELASTICSEARCH_PASSWORD}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: x-identity-service}
spec:
  template:
    metadata: {labels: {app.kubernetes.io/component: identity-service}}
    spec:
      containers:
        - name: identity-service
          envFrom: [{configMapRef: {name: c}}, {secretRef: {name: s}}, {secretRef: {name: es}}]
          env:
            - {name: STEPUP_GATE, value: ` + gate + `}
            - {name: TLS_ENABLED, value: "true"}
            - {name: TLS_CERT_FILE, value: /tls/tls.crt}
            - {name: TLS_KEY_FILE, value: /tls/tls.key}
`
}

func runOn(t *testing.T, in string) (int, string) {
	t.Helper()
	saved := os.Environ()
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range saved {
			k, v, _ := strings.Cut(kv, "=")
			_ = os.Setenv(k, v)
		}
	})
	var out strings.Builder
	failed, err := run(strings.NewReader(in), &out)
	if err != nil {
		t.Fatal(err)
	}
	return failed, out.String()
}

func TestAServiceThatWouldStartPasses(t *testing.T) {
	if failed, out := runOn(t, render("enforce", "require")); failed != 0 {
		t.Fatalf("want no refusal, got:\n%s", out)
	}
}

func TestWhatTheServiceRefusesIsReported(t *testing.T) {
	for name, in := range map[string]string{
		"STEPUP_GATE": render(`"off"`, "require"),
		"sslmode":     render("enforce", "disable"),
	} {
		failed, out := runOn(t, in)
		if failed != 1 || !strings.Contains(strings.ToLower(out), strings.ToLower(name)) {
			t.Errorf("%s: failed=%d, output:\n%s", name, failed, out)
		}
	}
}

func TestARenderWithoutServicesIsAnError(t *testing.T) {
	if _, err := run(strings.NewReader("kind: Service\nmetadata: {name: x}\n"), &strings.Builder{}); err == nil {
		t.Fatal("a render with no service in it passed")
	}
}
