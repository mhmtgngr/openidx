package access

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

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
func (c agentContract) checkType(t *testing.T, name string, typ reflect.Type) {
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
func (c agentContract) checkMessage(t *testing.T, name string, raw []byte) {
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
}

func TestAgentContractServerTypes(t *testing.T) {
	c := loadAgentContract(t)
	for name, v := range map[string]any{
		"EnrollRequest":  enrollRequest{},
		"ConfigResponse": agentConfigResponse{},
		"ReportRequest":  agentReport{},
		"ConsentRequest": consentDecisionRequest{},
		"CommandResult":  agentCommandResultRequest{},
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
