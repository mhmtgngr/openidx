package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

// The agent and this server are separate modules and cannot share types.
// api/agent-v1.yaml says what they send each other, and each side checks its
// own types against it: this file here, agent/internal/agent/contract_test.go
// there. The messages in api/agent-v1/ are used by both.
const (
	agentContractFile = "../../api/agent-v1.yaml"
	agentContractDir  = "../../api/agent-v1/"
)

type contractSchema struct {
	Ref           string                    `yaml:"$ref"`
	Properties    map[string]contractSchema `yaml:"properties"`
	Required      []string                  `yaml:"required"`
	Items         *contractSchema           `yaml:"items"`
	ServerIgnores bool                      `yaml:"x-server-ignores"`
}

type agentContract map[string]contractSchema

// contractReporter is where a check says what differs: the test itself, or
// the record the rename tests read.
type contractReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

func loadAgentContract(t *testing.T) agentContract {
	t.Helper()
	raw, err := os.ReadFile(agentContractFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas agentContract `yaml:"schemas"`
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
func (c agentContract) checkType(t contractReporter, name string, typ reflect.Type) {
	t.Helper()
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
		typ = typ.Elem()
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
		if tag == "" {
			t.Errorf("%v.%s has no JSON name", typ, f.Name)
			continue
		}
		fields[tag] = true
		prop, ok := schema.Properties[tag]
		if !ok {
			t.Errorf("%v has %q, which %s in %s does not", typ, tag, name, agentContractFile)
			continue
		}
		if prop.ServerIgnores {
			t.Errorf("%v reads %q, which %s marks x-server-ignores", typ, tag, name)
		}
		if next := prop.target(); next != "" {
			c.checkType(t, next, f.Type)
		}
	}
	for prop, s := range schema.Properties {
		if !fields[prop] && !s.ServerIgnores {
			t.Errorf("%s has %q, which %v does not", name, prop, typ)
		}
	}
}

// checkMessage checks a JSON object against the named schema: no field the
// schema lacks, and every required one present.
func (c agentContract) checkMessage(t contractReporter, name string, raw []byte) {
	t.Helper()
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		for _, item := range list {
			c.checkMessage(t, name, item)
		}
		return
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Errorf("%s: %v in %s", name, err, raw)
		return
	}
	schema, ok := c[name]
	if !ok {
		t.Errorf("no schema %s", name)
		return
	}
	for _, key := range schema.Required {
		if _, ok := msg[key]; !ok {
			t.Errorf("%s lacks %q: %s", name, key, raw)
		}
	}
	for key, value := range msg {
		prop, ok := schema.Properties[key]
		if !ok {
			t.Errorf("%s has %q, which the schema does not", name, key)
			continue
		}
		if next := prop.target(); next != "" && string(value) != "null" {
			c.checkMessage(t, next, value)
		}
	}
}

func readContractMessage(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(agentContractDir + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// agentContractMessages is every file in api/agent-v1/ and its schema.
var agentContractMessages = map[string]string{
	"enroll-request":      "EnrollRequest",
	"enroll-response":     "EnrollResponse",
	"config-response":     "ConfigResponse",
	"report-request":      "ReportRequest",
	"report-request-flat": "ReportRequest",
	"report-response":     "ReportResponse",

	"tpm-challenge-request":   "TPMChallengeRequest",
	"tpm-unavailable-request": "TPMChallengeRequest",
	"tpm-challenge-response":  "TPMChallengeResponse",
	"tpm-proof-request":       "TPMProofRequest",
	"tpm-proof-response":      "TPMProofResponse",
}

func TestAgentContractServerTypes(t *testing.T) {
	c := loadAgentContract(t)
	for name, v := range map[string]any{
		"EnrollRequest":  enrollRequest{},
		"ConfigResponse": agentConfigResponse{},
		"ReportRequest":  agentReport{},
		// /agent/device-key and /enroll.
		"DeviceKey":            deviceKeyRequest{},
		"OverlayTicketRequest": darkEnrollRequest{},
		"ConsentRequest":       consentDecisionRequest{},
		"CommandResult":        agentCommandResultRequest{},
		"TPMChallengeRequest":  tpmChallengeRequest{},
		"TPMChallengeResponse": tpmChallengeResponse{},
		"TPMProofRequest":      tpmProofRequest{},
		"TPMProofResponse":     tpmProofResponse{},
		// tunnel_status.services also takes bare names, so the schema does
		// not refer to this from there.
		"TunnelService": agentTunnelService{},
	} {
		c.checkType(t, name, reflect.TypeOf(v))
	}
	if gaps := len(tunnelPolicyGaps); gaps != 3 {
		t.Errorf("the server knows %d policy gaps; update policy_gaps in %s and this test", gaps, agentContractFile)
	}
}

func TestAgentContractMessages(t *testing.T) {
	c := loadAgentContract(t)
	files, err := os.ReadDir(agentContractDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(f.Name(), ".json")
		schema, ok := agentContractMessages[name]
		if !ok {
			t.Errorf("%s is checked by nothing", f.Name())
			continue
		}
		c.checkMessage(t, schema, readContractMessage(t, name))
	}
	if len(files) != len(agentContractMessages) {
		t.Errorf("%d messages, want %d", len(files), len(agentContractMessages))
	}
}

// The answers the server builds without a type. Here the enrolment answer
// with every field it can carry; the database tests check the others
// (DeviceKeyResponse, ReportResponse, ClaimResponse, OverlayTicket, Error).
func TestAgentContractEnrollAnswer(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c := loadAgentContract(t)
	mini := miniredis.RunT(t)
	h := NewAgentAPIHandler(zap.NewNop(), nil, nil, nil)
	h.SetRedis(redis.NewClient(&redis.Options{Addr: mini.Addr()}))
	creds := issuedAgentCredentials{AgentID: "agent-1", DeviceID: "device-1", AuthToken: "credential",
		Status: "active", ZitiJWT: "overlay-ticket", ZitiService: "openidx-access"}
	extra := h.mintPushEnrollExtra(context.Background(), &enrollmentSession{ID: "session-1"}, creds, false)
	if extra == nil {
		t.Fatal("no push ticket was minted")
	}
	extra["device_key_bound"] = true
	w := httptest.NewRecorder()
	gctx, _ := gin.CreateTestContext(w)
	writeEnrollResponse(gctx, creds, "session", extra)
	c.checkMessage(t, "EnrollResponse", w.Body.Bytes())
	checkEveryProperty(t, c, "EnrollResponse", w.Body.Bytes())
}

// checkEveryProperty is the other direction of checkMessage, for an answer the
// server builds without a type: every field the schema names is in it.
func checkEveryProperty(t *testing.T, c agentContract, name string, raw []byte) {
	t.Helper()
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatalf("%s: %v in %s", name, err, raw)
	}
	for prop := range c[name].Properties {
		if _, ok := msg[prop]; !ok {
			t.Errorf("%s has %q, which the server did not send: %s", name, prop, raw)
		}
	}
}

// contractFindings records what a check reported.
type contractFindings []string

func (f *contractFindings) Helper() {}

func (f *contractFindings) Errorf(format string, args ...any) {
	*f = append(*f, fmt.Sprintf(format, args...))
}

func (f contractFindings) mention(word string) bool {
	return strings.Contains(strings.Join(f, "\n"), `"`+word+`"`)
}

// renamedField is typ with one field's JSON name changed, as an edit to the
// Go side alone would leave it.
func renamedField(t *testing.T, typ reflect.Type, from, to string) reflect.Type {
	t.Helper()
	var fields []reflect.StructField
	found := false
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == from {
			f.Tag, found = reflect.StructTag(`json:"`+to+`"`), true
		}
		fields = append(fields, f)
	}
	if !found {
		t.Fatalf("%v has no field %q", typ, from)
	}
	return reflect.StructOf(fields)
}

// The checks above go red when one side alone renames a field: the schema,
// the Go type or a message.
func TestAgentContractCatchesARename(t *testing.T) {
	check := func(c agentContract, typ reflect.Type) (found contractFindings) {
		c.checkType(&found, "EnrollRequest", typ)
		return found
	}
	typ := reflect.TypeOf(enrollRequest{})
	if got := check(loadAgentContract(t), typ); len(got) != 0 {
		t.Fatalf("unchanged, the check reports %v", got)
	}

	renamed := loadAgentContract(t)
	props := renamed["EnrollRequest"].Properties
	props["host_name"] = props["hostname"]
	delete(props, "hostname")
	if got := check(renamed, typ); !got.mention("hostname") || !got.mention("host_name") {
		t.Errorf("renamed in the schema only: %v", got)
	}

	got := check(loadAgentContract(t), renamedField(t, typ, "hostname", "host_name"))
	if !got.mention("hostname") || !got.mention("host_name") {
		t.Errorf("renamed in the Go type only: %v", got)
	}

	// A field of a schema the type only refers to.
	nested := loadAgentContract(t)
	props = nested["DeviceKey"].Properties
	props["key"] = props["public_key"]
	delete(props, "public_key")
	if got := check(nested, typ); !got.mention("key") || !got.mention("public_key") {
		t.Errorf("renamed in a nested schema: %v", got)
	}

	message := func(raw []byte) (found contractFindings) {
		loadAgentContract(t).checkMessage(&found, "EnrollResponse", raw)
		return found
	}
	raw := readContractMessage(t, "enroll-response")
	if got := message(raw); len(got) != 0 {
		t.Fatalf("unchanged, the check reports %v", got)
	}
	got = message([]byte(strings.Replace(string(raw), `"auth_token"`, `"token"`, 1)))
	if !got.mention("auth_token") || !got.mention("token") {
		t.Errorf("renamed in a message: %v", got)
	}
}
