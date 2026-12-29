package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.yaml.in/yaml/v3"

	"github.com/openidx/openidx/agent/internal/checks"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/tunnel"
	"github.com/openidx/openidx/agent/internal/updater"
)

// The agent and the access service are separate modules and cannot share
// types. api/agent-v1.yaml says what they send each other, and each side
// checks its own types against it: this file here,
// internal/access/agent_contract_test.go there. The messages in api/agent-v1/
// are used by both.
const (
	contractFile = "../../../api/agent-v1.yaml"
	contractDir  = "../../../api/agent-v1/"
)

type contractSchema struct {
	Ref          string                    `yaml:"$ref"`
	Properties   map[string]contractSchema `yaml:"properties"`
	Items        *contractSchema           `yaml:"items"`
	AgentIgnores bool                      `yaml:"x-go-agent-ignores"`
}

type contract map[string]contractSchema

// reporter is where a check says what differs: the test itself, or the record
// TestContractCatchesARename reads.
type reporter interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

func loadContract(t *testing.T) contract {
	t.Helper()
	raw, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas contract `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas
}

// target is the named schema a property refers to, itself or by its items.
func (s contractSchema) target() string {
	if s.Items != nil && s.Ref == "" {
		return s.Items.target()
	}
	return strings.TrimPrefix(s.Ref, "#/components/schemas/")
}

// checkType compares a struct's JSON fields with the named schema, both ways,
// and follows the fields that refer to another schema.
func (c contract) checkType(t reporter, name string, typ reflect.Type) {
	t.Helper()
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
		typ = typ.Elem()
	}
	if typ == reflect.TypeFor[checks.CheckConfig]() {
		return // reads several shapes itself; TestContractConfig covers it
	}
	schema, ok := c[name]
	if !ok || typ.Kind() != reflect.Struct {
		t.Errorf("%s: no such schema, or %v is not a struct", name, typ)
		return
	}
	fields := map[string]bool{}
	for i := range typ.NumField() {
		f := typ.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || tag == "-" {
			continue
		}
		fields[tag] = true
		prop, ok := schema.Properties[tag]
		if !ok {
			t.Errorf("%v has %q, which %s in %s does not", typ, tag, name, contractFile)
			continue
		}
		if prop.AgentIgnores {
			t.Errorf("%v uses %q, which %s marks x-go-agent-ignores", typ, tag, name)
		}
		if next := prop.target(); next != "" {
			c.checkType(t, next, f.Type)
		}
	}
	for prop, s := range schema.Properties {
		if name == "ConfigResponse" && (prop == "enrollment_status" || prop == "device_trusted") {
			continue // read by internal/control, whose test reads the same message
		}
		if !fields[prop] && !s.AgentIgnores {
			t.Errorf("%s has %q, which %v does not", name, prop, typ)
		}
	}
}

// checkSent compares a request body the agent really sent with the named
// schema: every field is known, and every one not marked optional for this
// machine is there.
func (c contract) checkSent(t reporter, name string, raw []byte, optional ...string) {
	t.Helper()
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatalf("%s: %v in %s", name, err, raw)
	}
	schema := c[name]
	for key, value := range msg {
		prop, ok := schema.Properties[key]
		if !ok || prop.AgentIgnores {
			t.Errorf("the agent sends %q, which %s does not say", key, name)
		}
		if next := prop.target(); next != "" {
			c.checkSent(t, next, value)
		}
	}
	for key, prop := range schema.Properties {
		if _, ok := msg[key]; !ok && !prop.AgentIgnores && !strings.Contains(" "+strings.Join(optional, " ")+" ", " "+key+" ") {
			t.Errorf("%s has %q, which the agent does not send", name, key)
		}
	}
}

func readMessage(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(contractDir + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestContractTypes(t *testing.T) {
	c := loadContract(t)
	for name, v := range map[string]any{
		"EnrollResponse": transport.EnrollResponse{},
		"ClaimResponse":  transport.ClaimResult{},
		"ConfigResponse": ServerConfig{},
		"ReportRequest":  reportPayload{},

		"TPMChallengeRequest":  transport.TPMChallengeRequest{},
		"TPMChallengeResponse": transport.TPMChallengeResponse{},
		"TPMProofRequest":      transport.TPMProofRequest{},
		"TPMProofResponse":     transport.TPMProofResponse{},
	} {
		c.checkType(t, name, reflect.TypeOf(v))
	}
}

// What the agent sends, taken off the wire.
func TestContractRequests(t *testing.T) {
	c := loadContract(t)
	sent := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/access/agent/")
		sent[path] = body
		if path == "enroll" {
			_, _ = w.Write(readMessage(t, "enroll-response"))
		}
	}))
	defer srv.Close()

	client := transport.NewClient(srv.URL, "agent-credential", "agent-1")
	client.SetEnrollmentDeviceKey("cHVibGlj", "file")
	got, err := client.Enroll("enrolment-token")
	if err != nil {
		t.Fatal(err)
	}
	want := transport.EnrollResponse{
		AgentID: "agent-1", DeviceID: "device-1", AuthToken: "agent-credential", Status: "active",
		ZitiJWT: "overlay-ticket", ZitiService: "openidx-access", PushEnrollToken: "push-ticket",
		PushEnrollPath: "/api/v1/identity/mfa/push/enroll/complete", PushEnrollExpiresIn: 300, DeviceKeyBound: true,
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("enrolled as %+v, want %+v", *got, want)
	}
	c.checkSent(t, "EnrollRequest", sent["enroll"], "device_fingerprint_prev")

	if err := client.RegisterDeviceKey("cHVibGlj", "file", nullSigner{}); err != nil {
		t.Fatal(err)
	}
	c.checkSent(t, "DeviceKey", sent["device-key"])

	if err := client.SendConsent("session-1", "grant"); err != nil {
		t.Fatal(err)
	}
	c.checkSent(t, "ConsentRequest", sent["remote-support/sessions/session-1/consent"])

	a := &Agent{client: client, logger: zap.NewNop()}
	if err := a.sendCommandResult("command-1", commandOutcome{status: "done", artifact: []byte("x"), artifactName: "logs.tar.gz"}); err != nil {
		t.Fatal(err)
	}
	c.checkSent(t, "CommandResult", sent["commands/command-1/result"])
}

type nullSigner struct{}

func (nullSigner) SignRequest(string, string, []byte) (string, string, error) {
	return "0", "signature", nil
}

// The report, byte for byte the message the server's test posts.
func TestContractReport(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	seen := at.Add(-time.Minute)
	got, err := json.MarshalIndent(reportPayload{
		AgentID: "agent-1", DeviceID: "device-1",
		Results: []engineResult{
			{CheckType: "os_version", Severity: "high", RanAt: at, Result: resultDetail{Status: checks.StatusPass, Score: 1,
				Message: "up to date", Details: map[string]any{"version": "10.0.26100"}}},
			{CheckType: "disk_encryption", Severity: "medium", RanAt: at, Result: resultDetail{Status: checks.StatusFail,
				Message: "not encrypted", Remediation: "Turn on disk encryption"}},
		},
		ReportedAt: at.Add(time.Second),
		TunnelStatus: &tunnel.Status{
			State: tunnel.StateConnected, Version: "1.18.7", LastSeen: &seen, Services: []string{"files", "git"}, Mode: "split",
			PolicyVersion: "0123456789abcdef", PolicyGaps: []string{"block_direct", "name_resolution"}, LastError: "nft: not installed",
		},
		LoggedOnUser: "dana@example.test", AgentVersion: "0.6.0",
		UpdateResult: &updater.Result{State: "failed", Version: "0.7.0", Error: "signature", At: "2026-12-01T09:00:00Z"},

		SignsRequests: true,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if want := readMessage(t, "report-request"); !bytes.Equal(append(got, '\n'), want) {
		t.Errorf("the agent reports\n%s\n%sreport-request.json has\n%s", got, contractDir, want)
	}
}

// The TPM attestation messages, both ways.
func TestContractTPM(t *testing.T) {
	for name, v := range map[string]any{
		"tpm-challenge-request":   &transport.TPMChallengeRequest{},
		"tpm-unavailable-request": &transport.TPMChallengeRequest{},
		"tpm-challenge-response":  &transport.TPMChallengeResponse{},
		"tpm-proof-request":       &transport.TPMProofRequest{},
		"tpm-proof-response":      &transport.TPMProofResponse{},
	} {
		want := readMessage(t, name)
		if err := json.Unmarshal(want, v); err != nil {
			t.Fatal(err)
		}
		got, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(got, '\n'), want) {
			t.Errorf("the agent reads %s as\n%s", name, got)
		}
	}
}

// The configuration, and the policy a report's answer carries, as the agent
// reads them.
func TestContractConfig(t *testing.T) {
	yes := true
	policy := OrgNetworkPolicy{
		AlwaysOn: &yes, SplitTunnel: &yes, BlockDirectCorporateCIDRs: &yes, CorporateCIDRs: []string{"10.0.0.0/8"},
		Version: "0123456789abcdef", NameResolution: "agent",
		NamePins:        []NamePinWire{{Name: "files.example.test", IP: "100.64.0.10", Service: "files"}},
		NamePinsVersion: "fedcba9876543210",
	}
	var got ServerConfig
	if err := json.Unmarshal(readMessage(t, "config-response"), &got); err != nil {
		t.Fatal(err)
	}
	if got.RemoteSupport == nil || len(got.RemoteSupport.ICEServersRaw) == 0 || len(got.Commands) != 1 ||
		!bytes.Contains(got.Commands[0].Args, []byte(`"debug"`)) {
		t.Fatalf("read %+v", got)
	}
	got.RemoteSupport.ICEServersRaw, got.Commands[0].Args = nil, nil
	want := ServerConfig{
		Checks: []CheckConfig{
			{Type: "os_version", Severity: "high", Params: map[string]any{"min_version": "10.0"}},
			{Type: "disk_encryption", Severity: "critical", Disabled: true},
		},
		ReportInterval: "1h", EnforcementPolicy: "enforce", OrgNetworkPolicy: &policy, Unclaimed: true,
		EnrollmentStatus: "active", DeviceTrusted: true,
		RemoteSupport: &RemoteSupportBlock{
			SessionID: "session-1", Mode: "control", WSPath: "/api/v1/access/agent/remote-support/sessions/session-1/ws",
			Recording: true, ConsentRequired: true, ConsentStatus: "pending",
			ConsentPath: "/api/v1/access/agent/remote-support/sessions/session-1/consent",
			ZitiService: "openidx-access", Transport: "relay",
		},
		Update: &updater.Target{ManifestURL: "https://openidx.example.test/downloads/agent/stable/latest.json",
			TargetVersion: "0.7.0", Channel: "stable", Paused: true, AllowDowngrade: true},
		Commands: []Command{{ID: "command-1", Kind: "set_options"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%+v\nwant\n%+v", got, want)
	}

	var answer reportResponse
	if err := json.Unmarshal(readMessage(t, "report-response"), &answer); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(answer.OrgNetworkPolicy, &policy) {
		t.Errorf("the report's answer carries %+v, want %+v", answer.OrgNetworkPolicy, policy)
	}
}

// findings records what a check reported.
type findings []string

func (f *findings) Helper() {}

func (f *findings) Errorf(format string, args ...any) {
	*f = append(*f, fmt.Sprintf(format, args...))
}

func (f *findings) Fatalf(format string, args ...any) { f.Errorf(format, args...) }

func (f findings) mention(word string) bool {
	return strings.Contains(strings.Join(f, "\n"), `"`+word+`"`)
}

// The checks above go red when a field has another name in the schema than in
// the agent.
func TestContractCatchesARename(t *testing.T) {
	renamed := func(schema, from, to string) contract {
		c := loadContract(t)
		props := c[schema].Properties
		if _, ok := props[from]; !ok {
			t.Fatalf("%s has no %q", schema, from)
		}
		props[to] = props[from]
		delete(props, from)
		return c
	}

	typed := func(c contract) (found findings) {
		c.checkType(&found, "EnrollResponse", reflect.TypeOf(transport.EnrollResponse{}))
		return found
	}
	if got := typed(loadContract(t)); len(got) != 0 {
		t.Fatalf("unchanged, the check reports %v", got)
	}
	if got := typed(renamed("EnrollResponse", "auth_token", "token")); !got.mention("auth_token") || !got.mention("token") {
		t.Errorf("a renamed response field: %v", got)
	}

	sent := func(c contract) (found findings) {
		c.checkSent(&found, "ConsentRequest", []byte(`{"decision":"grant"}`))
		return found
	}
	if got := sent(loadContract(t)); len(got) != 0 {
		t.Fatalf("unchanged, the check reports %v", got)
	}
	if got := sent(renamed("ConsentRequest", "decision", "answer")); !got.mention("decision") || !got.mention("answer") {
		t.Errorf("a renamed request field: %v", got)
	}
}
