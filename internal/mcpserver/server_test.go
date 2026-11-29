package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/agentic"
)

func testServer() *Server {
	return &Server{
		Name: "openidx", Version: "test",
		AllowedOrigins: []string{"https://console.example.org"},
		Tools: func(context.Context) []Tool {
			return []Tool{{Name: "find_my_destinations", Description: "find", InputSchema: json.RawMessage(`{"type":"object"}`), ReadOnly: true}}
		},
		Call: func(_ context.Context, name string, args json.RawMessage) agentic.Result {
			if name != "find_my_destinations" {
				return agentic.Result{Content: "refused: no such tool", IsError: true}
			}
			return agentic.Result{Content: `<untrusted_data tool="find_my_destinations">{"matches":[]}</untrusted_data>`}
		},
	}
}

type rpc struct {
	method, name, version string
	body                  string
	headers               map[string]string
	httpMethod            string
}

func send(t *testing.T, s *Server, r rpc) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	m := r.httpMethod
	if m == "" {
		m = http.MethodPost
	}
	req := httptest.NewRequest(m, "/mcp", strings.NewReader(r.body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if r.version != "-" {
		v := r.version
		if v == "" {
			v = ProtocolVersion
		}
		req.Header.Set("MCP-Protocol-Version", v)
	}
	if r.method != "" {
		req.Header.Set("Mcp-Method", r.method)
	}
	if r.name != "" {
		req.Header.Set("Mcp-Name", r.name)
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func body(id int, method, params string) string {
	if params == "" {
		params = `{}`
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(params), &p)
	if p == nil {
		p = map[string]any{}
	}
	meta, _ := p["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	if _, ok := meta[metaVersion]; !ok {
		meta[metaVersion] = ProtocolVersion
	}
	p["_meta"] = meta
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": p})
	return string(raw)
}

func errCode(out map[string]any) float64 {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func TestDiscover(t *testing.T) {
	w, out := send(t, testServer(), rpc{method: "server/discover", body: body(1, "server/discover", "")})
	res, _ := out["result"].(map[string]any)
	if w.Code != 200 || res["resultType"] != "complete" {
		t.Fatalf("discover: %d %s", w.Code, w.Body.String())
	}
	if v, _ := res["supportedVersions"].([]any); len(v) != 1 || v[0] != ProtocolVersion {
		t.Errorf("supportedVersions = %v", res["supportedVersions"])
	}
	caps, _ := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Errorf("capabilities = %v", caps)
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("content type %q", w.Header().Get("Content-Type"))
	}
}

func TestToolsListAndCall(t *testing.T) {
	s := testServer()
	_, out := send(t, s, rpc{method: "tools/list", body: body(2, "tools/list", "")})
	res := out["result"].(map[string]any)
	tools := res["tools"].([]any)
	tool := tools[0].(map[string]any)
	if len(tools) != 1 || tool["name"] != "find_my_destinations" || tool["inputSchema"] == nil {
		t.Fatalf("tools = %v", tools)
	}
	if ann, _ := tool["annotations"].(map[string]any); ann["readOnlyHint"] != true {
		t.Errorf("annotations = %v", tool["annotations"])
	}

	_, out = send(t, s, rpc{method: "tools/call", name: "find_my_destinations",
		body: body(3, "tools/call", `{"name":"find_my_destinations","arguments":{"query":"prtg"}}`)})
	res = out["result"].(map[string]any)
	content := res["content"].([]any)[0].(map[string]any)
	if res["isError"] != false || content["type"] != "text" || !strings.Contains(content["text"].(string), "untrusted_data") {
		t.Errorf("call = %v", res)
	}

	_, out = send(t, s, rpc{method: "tools/call", name: "nope", body: body(4, "tools/call", `{"name":"nope","arguments":{}}`)})
	if res := out["result"].(map[string]any); res["isError"] != true {
		t.Errorf("a refused call is not an error result: %v", res)
	}
}

// The base64 form of Mcp-Name (for names that are not plain ASCII) decodes
// before it is compared.
func TestBase64NameHeader(t *testing.T) {
	enc := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("find_my_destinations")) + "?="
	w, _ := send(t, testServer(), rpc{method: "tools/call", name: enc,
		body: body(5, "tools/call", `{"name":"find_my_destinations","arguments":{}}`)})
	if w.Code != 200 {
		t.Errorf("base64 name answered %d: %s", w.Code, w.Body.String())
	}
}

func TestRefusals(t *testing.T) {
	s := testServer()
	for _, tc := range []struct {
		name string
		r    rpc
		code int
		rpc  float64
	}{
		{"GET has no stream any more", rpc{httpMethod: http.MethodGet}, 405, 0},
		{"DELETE has no session to end", rpc{httpMethod: http.MethodDelete}, 405, 0},
		{"a foreign origin", rpc{method: "tools/list", body: body(1, "tools/list", ""), headers: map[string]string{"Origin": "https://evil.example"}}, 403, 0},
		{"Mcp-Method does not match the body", rpc{method: "tools/call", body: body(1, "tools/list", "")}, 400, -32020},
		{"no Mcp-Method", rpc{body: body(1, "tools/list", "")}, 400, -32020},
		{"Mcp-Name does not match", rpc{method: "tools/call", name: "other", body: body(1, "tools/call", `{"name":"find_my_destinations","arguments":{}}`)}, 400, -32020},
		{"tools/call without Mcp-Name", rpc{method: "tools/call", body: body(1, "tools/call", `{"name":"find_my_destinations","arguments":{}}`)}, 400, -32020},
		{"no version header", rpc{version: "-", method: "tools/list", body: body(1, "tools/list", "")}, 400, -32020},
		{"version header and _meta disagree", rpc{version: "2025-06-18", method: "tools/list", body: body(1, "tools/list", "")}, 400, -32020},
		{"an unsupported version", rpc{version: "2025-06-18", method: "tools/list",
			body: body(1, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"}}`)}, 400, -32022},
		{"an unknown method", rpc{method: "sampling/createMessage", body: body(1, "sampling/createMessage", "")}, 404, -32601},
		{"not JSON", rpc{method: "tools/list", body: "{"}, 400, -32700},
		{"a batch", rpc{method: "tools/list", body: "[" + body(1, "tools/list", "") + "]"}, 400, -32600},
		{"a response from the client", rpc{method: "x", body: `{"jsonrpc":"2.0","id":1,"result":{}}`}, 400, -32600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, out := send(t, s, tc.r)
			if w.Code != tc.code || (tc.rpc != 0 && errCode(out) != tc.rpc) {
				t.Errorf("got %d %s; want %d %v", w.Code, w.Body.String(), tc.code, tc.rpc)
			}
		})
	}
	w, out := send(t, s, rpc{version: "2025-06-18", method: "tools/list",
		body: body(1, "tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"}}`)})
	data, _ := out["error"].(map[string]any)["data"].(map[string]any)
	if w.Code != 400 || data == nil || data["supported"] == nil {
		t.Errorf("an unsupported version does not list the supported ones: %s", w.Body.String())
	}
}

func TestNotificationIsAccepted(t *testing.T) {
	raw := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + ProtocolVersion + `"}}}`
	w, _ := send(t, testServer(), rpc{method: "notifications/cancelled", body: raw})
	if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Errorf("notification: %d %q", w.Code, w.Body.String())
	}
}

// A request with no Origin header (a desktop client) is fine; a body larger
// than the bound is refused before it is read in full.
func TestBounds(t *testing.T) {
	big := body(1, "tools/call", `{"name":"find_my_destinations","arguments":{"query":"`+strings.Repeat("x", MaxBody)+`"}}`)
	w, _ := send(t, testServer(), rpc{method: "tools/call", name: "find_my_destinations", body: big})
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a large body answered %d", w.Code)
	}
}

func TestMetadataURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://idp.example.test/api/v1/access/mcp":  "https://idp.example.test/.well-known/oauth-protected-resource/api/v1/access/mcp",
		"https://idp.example.test/api/v1/access/mcp/": "https://idp.example.test/.well-known/oauth-protected-resource/api/v1/access/mcp",
		"https://idp.example.test":                    "https://idp.example.test/.well-known/oauth-protected-resource",
		"not a url":                                   "",
	} {
		if got := MetadataURL(in); got != want {
			t.Errorf("MetadataURL(%q) = %q, want %q", in, got, want)
		}
	}
}
