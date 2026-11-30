package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/agentic"
)

func testServer() *Server {
	return &Server{
		Name: "openidx", Version: "test",
		AllowedOrigins: []string{"https://console.example.org"},
		Tools: func(context.Context) []Tool {
			return []Tool{{Name: "find_my_destinations", Description: "find", InputSchema: json.RawMessage(`{"type":"object"}`), ReadOnly: true}}
		},
		Call: func(_ context.Context, call ToolCall) Outcome {
			if call.Name != "find_my_destinations" {
				return Outcome{Result: agentic.Result{Content: "refused: no such tool", IsError: true}}
			}
			return Outcome{Result: agentic.Result{Content: `<untrusted_data tool="find_my_destinations">{"matches":[]}</untrusted_data>`}}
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

// A tool may need the person to do something outside the client: the server
// answers input_required with a URL-mode elicitation, and the retry brings the
// client's answer and the state back to Call, with what the client said it
// can do.
func TestInputRequiredRoundTrip(t *testing.T) {
	var seen []ToolCall
	s := &Server{
		Name: "openidx", Version: "test",
		Call: func(_ context.Context, call ToolCall) Outcome {
			seen = append(seen, call)
			if call.State == "" {
				return Outcome{Input: map[string]ElicitURL{"confirm": {URL: "https://idp.example.test/assist/confirm/abc", Message: "Confirm in OpenIDX"}}, State: "abc"}
			}
			return Outcome{Result: agentic.Result{Content: "done"}}
		},
	}
	caps := `"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"url":{}}}`
	_, out := send(t, s, rpc{method: "tools/call", name: "offer_connect",
		body: body(1, "tools/call", `{"name":"offer_connect","arguments":{"target":"pam:x"},"_meta":{`+caps+`}}`)})
	res := out["result"].(map[string]any)
	if res["resultType"] != "input_required" || res["requestState"] != "abc" {
		t.Fatalf("first call = %v", res)
	}
	req := res["inputRequests"].(map[string]any)["confirm"].(map[string]any)
	params := req["params"].(map[string]any)
	if req["method"] != "elicitation/create" || params["mode"] != "url" ||
		params["url"] != "https://idp.example.test/assist/confirm/abc" || params["message"] != "Confirm in OpenIDX" {
		t.Errorf("input request = %v", req)
	}
	if _, has := res["content"]; has {
		t.Errorf("an input_required result carries content: %v", res)
	}
	if len(seen) != 1 || !seen[0].Caps.ElicitURL || seen[0].Caps.ElicitForm || seen[0].Name != "offer_connect" ||
		!strings.Contains(string(seen[0].Args), "pam:x") {
		t.Errorf("first call reached Call as %+v", seen)
	}

	_, out = send(t, s, rpc{method: "tools/call", name: "offer_connect",
		body: body(2, "tools/call", `{"name":"offer_connect","arguments":{"target":"pam:x"},"requestState":"abc",`+
			`"inputResponses":{"confirm":{"action":"accept"}},"_meta":{`+caps+`}}`)})
	res = out["result"].(map[string]any)
	if res["resultType"] != "complete" || res["content"].([]any)[0].(map[string]any)["text"] != "done" {
		t.Errorf("retry = %v", res)
	}
	if len(seen) != 2 || seen[1].State != "abc" || seen[1].Responses["confirm"].Action != "accept" {
		t.Errorf("retry reached Call as %+v", seen[1])
	}
}

func TestClientCapabilities(t *testing.T) {
	for meta, want := range map[string]ClientCaps{
		``: {},
		`,"io.modelcontextprotocol/clientCapabilities":{}`:                                   {},
		`,"io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}`:                   {ElicitForm: true},
		`,"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}`:          {ElicitForm: true},
		`,"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"url":{}}}`:           {ElicitURL: true},
		`,"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{},"url":{}}}`: {ElicitForm: true, ElicitURL: true},
		`,"io.modelcontextprotocol/clientCapabilities":{"elicitation":"yes"}`:                {},
	} {
		var got ClientCaps
		s := &Server{Call: func(_ context.Context, call ToolCall) Outcome { got = call.Caps; return Outcome{} }}
		raw := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","_meta":{"io.modelcontextprotocol/protocolVersion":"` +
			ProtocolVersion + `"` + meta + `}}}`
		send(t, s, rpc{method: "tools/call", name: "t", body: raw})
		if got != want {
			t.Errorf("meta %s: caps %+v, want %+v", meta, got, want)
		}
	}
}

func promptServer() *Server {
	return &Server{
		Name: "openidx", Version: "test",
		Prompts: []Prompt{{
			Name: "connect", Title: "Connect", Description: "Get to a place",
			Arguments: []PromptArgument{{Name: "target", Description: "where", Required: true}},
			Render:    func(args map[string]string) string { return "Find " + args["target"] },
		}},
		Complete: func(_ context.Context, prompt, argument, value string) []string {
			if prompt != "connect" || argument != "target" {
				return nil
			}
			out := make([]string, 150)
			for i := range out {
				out[i] = value + "-x"
			}
			return out
		},
	}
}

func TestPrompts(t *testing.T) {
	s := promptServer()
	_, out := send(t, s, rpc{method: "server/discover", body: body(1, "server/discover", "")})
	caps := out["result"].(map[string]any)["capabilities"].(map[string]any)
	if _, ok := caps["prompts"]; !ok {
		t.Errorf("discover hides prompts: %v", caps)
	}
	if _, ok := caps["completions"]; !ok {
		t.Errorf("discover hides completions: %v", caps)
	}

	_, out = send(t, s, rpc{method: "prompts/list", body: body(2, "prompts/list", "")})
	prompts := out["result"].(map[string]any)["prompts"].([]any)
	p := prompts[0].(map[string]any)
	arg := p["arguments"].([]any)[0].(map[string]any)
	if len(prompts) != 1 || p["name"] != "connect" || p["title"] != "Connect" || arg["name"] != "target" || arg["required"] != true {
		t.Errorf("prompts = %v", prompts)
	}

	_, out = send(t, s, rpc{method: "prompts/get", name: "connect", body: body(3, "prompts/get", `{"name":"connect","arguments":{"target":"PRTG"}}`)})
	res := out["result"].(map[string]any)
	msg := res["messages"].([]any)[0].(map[string]any)
	content := msg["content"].(map[string]any)
	if res["resultType"] != "complete" || msg["role"] != "user" || content["type"] != "text" || content["text"] != "Find PRTG" {
		t.Errorf("prompts/get = %v", res)
	}

	for name, params := range map[string]string{
		"an unknown prompt":           `{"name":"nope","arguments":{}}`,
		"a missing argument":          `{"name":"connect","arguments":{}}`,
		"an argument that is no text": `{"name":"connect","arguments":{"target":7}}`,
	} {
		n := "connect"
		if strings.Contains(params, "nope") {
			n = "nope"
		}
		_, out := send(t, s, rpc{method: "prompts/get", name: n, body: body(4, "prompts/get", params)})
		if errCode(out) != -32602 {
			t.Errorf("%s: %v", name, out)
		}
	}

	_, out = send(t, s, rpc{method: "completion/complete", body: body(5, "completion/complete",
		`{"ref":{"type":"ref/prompt","name":"connect"},"argument":{"name":"target","value":"pr"}}`)})
	comp := out["result"].(map[string]any)["completion"].(map[string]any)
	if vals := comp["values"].([]any); len(vals) != 100 || vals[0] != "pr-x" || comp["hasMore"] != true || comp["total"] != float64(150) {
		t.Errorf("completion = %v", comp)
	}
	_, out = send(t, s, rpc{method: "completion/complete", body: body(6, "completion/complete",
		`{"ref":{"type":"ref/resource","uri":"openidx://x"},"argument":{"name":"target","value":"pr"}}`)})
	if comp := out["result"].(map[string]any)["completion"].(map[string]any); len(comp["values"].([]any)) != 0 {
		t.Errorf("a resource completion = %v", comp)
	}
}

// A server with no prompts and no completion says so and answers neither.
func TestNoPromptsNoCompletion(t *testing.T) {
	s := testServer()
	_, out := send(t, s, rpc{method: "server/discover", body: body(1, "server/discover", "")})
	caps := out["result"].(map[string]any)["capabilities"].(map[string]any)
	if _, ok := caps["prompts"]; ok {
		t.Errorf("prompts offered: %v", caps)
	}
	if _, ok := caps["completions"]; ok {
		t.Errorf("completions offered: %v", caps)
	}
	if _, out := send(t, s, rpc{method: "completion/complete", body: body(2, "completion/complete", `{}`)}); errCode(out) != -32601 {
		t.Errorf("completion without a completer: %v", out)
	}
}

func resourceServer(content *atomic.Value, alive *atomic.Bool) *Server {
	return &Server{
		Name: "openidx", Version: "test",
		Resources: func(context.Context) []Resource {
			return []Resource{{URI: "openidx://my/map", Name: "my-map", Title: "My map", MimeType: "application/json"}}
		},
		Templates: []ResourceTemplate{{URITemplate: "openidx://my/cards/{id}", Name: "card", MimeType: "application/json"}},
		Read: func(_ context.Context, uri string) (string, bool) {
			if uri == "openidx://my/map" || strings.HasPrefix(uri, "openidx://my/cards/") {
				return content.Load().(string), true
			}
			return "", false
		},
		PollEvery: 10 * time.Millisecond,
		ListenFor: 300 * time.Millisecond,
		Alive:     func(context.Context) bool { return alive.Load() },
	}
}

func TestResources(t *testing.T) {
	var content atomic.Value
	content.Store(`{"nodes":[]}`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)

	_, out := send(t, s, rpc{method: "server/discover", body: body(1, "server/discover", "")})
	caps := out["result"].(map[string]any)["capabilities"].(map[string]any)
	if r, _ := caps["resources"].(map[string]any); r["subscribe"] != true {
		t.Errorf("resources capability = %v", caps["resources"])
	}

	_, out = send(t, s, rpc{method: "resources/list", body: body(2, "resources/list", "")})
	list := out["result"].(map[string]any)["resources"].([]any)
	if r := list[0].(map[string]any); len(list) != 1 || r["uri"] != "openidx://my/map" || r["mimeType"] != "application/json" {
		t.Errorf("resources = %v", list)
	}
	_, out = send(t, s, rpc{method: "resources/templates/list", body: body(3, "resources/templates/list", "")})
	tpl := out["result"].(map[string]any)["resourceTemplates"].([]any)
	if r := tpl[0].(map[string]any); r["uriTemplate"] != "openidx://my/cards/{id}" {
		t.Errorf("templates = %v", tpl)
	}

	_, out = send(t, s, rpc{method: "resources/read", name: "openidx://my/map", body: body(4, "resources/read", `{"uri":"openidx://my/map"}`)})
	c := out["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)
	if c["uri"] != "openidx://my/map" || c["text"] != `{"nodes":[]}` || c["mimeType"] != "application/json" {
		t.Errorf("read = %v", c)
	}
	if _, out := send(t, s, rpc{method: "resources/read", name: "openidx://nope", body: body(5, "resources/read", `{"uri":"openidx://nope"}`)}); errCode(out) != -32602 {
		t.Errorf("an unknown resource: %v", out)
	}
	if w, _ := send(t, s, rpc{method: "resources/read", body: body(6, "resources/read", `{"uri":"openidx://my/map"}`)}); w.Code != 400 {
		t.Errorf("resources/read without Mcp-Name: %d", w.Code)
	}
}

// sseMessages splits an SSE body into its JSON-RPC messages.
func sseMessages(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(raw, "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			var m map[string]any
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Fatalf("bad event %q: %v", data, err)
			}
			out = append(out, m)
		}
	}
	return out
}

// A listen is acknowledged, then told when a subscribed resource changes,
// and ends with a complete result when its time is up.
func TestSubscriptionsListen(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	go func() {
		time.Sleep(60 * time.Millisecond)
		content.Store(`v2`)
	}()
	w, _ := send(t, s, rpc{method: "subscriptions/listen", body: body(9, "subscriptions/listen",
		`{"notifications":{"resourceSubscriptions":["openidx://my/map","openidx://nope"],"toolsListChanged":true}}`)})
	if w.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("listen answered %q: %s", w.Header().Get("Content-Type"), w.Body.String())
	}
	msgs := sseMessages(t, w.Body.String())
	if len(msgs) < 3 {
		t.Fatalf("messages = %v", msgs)
	}
	ack := msgs[0]
	params := ack["params"].(map[string]any)
	agreed := params["notifications"].(map[string]any)
	subs, _ := agreed["resourceSubscriptions"].([]any)
	if ack["method"] != "notifications/subscriptions/acknowledged" ||
		params["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != float64(9) ||
		len(subs) != 1 || subs[0] != "openidx://my/map" || agreed["toolsListChanged"] == true {
		t.Errorf("ack = %v", ack)
	}
	upd := msgs[1]
	if upd["method"] != "notifications/resources/updated" || upd["params"].(map[string]any)["uri"] != "openidx://my/map" {
		t.Errorf("update = %v", upd)
	}
	updates := 0
	for _, m := range msgs {
		if m["method"] == "notifications/resources/updated" {
			updates++
		}
	}
	if updates != 1 {
		t.Errorf("%d updates for one change", updates)
	}
	last := msgs[len(msgs)-1]
	if last["id"] != float64(9) || last["result"].(map[string]any)["resultType"] != "complete" {
		t.Errorf("last = %v", last)
	}
}

// A listener whose authority ends is ended, and a server without a reader
// offers no subscriptions.
func TestListenEndsWhenNotAlive(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	s.ListenFor = 10 * time.Second
	go func() {
		time.Sleep(40 * time.Millisecond)
		alive.Store(false)
	}()
	start := time.Now()
	w, _ := send(t, s, rpc{method: "subscriptions/listen", body: body(3, "subscriptions/listen", `{"notifications":{"resourceSubscriptions":["openidx://my/map"]}}`)})
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the listen outlived its authority")
	}
	msgs := sseMessages(t, w.Body.String())
	if last := msgs[len(msgs)-1]; last["method"] != "notifications/cancelled" {
		t.Errorf("an ended listen closes with %v", last)
	}
	if _, out := send(t, testServer(), rpc{method: "subscriptions/listen", body: body(4, "subscriptions/listen", `{}`)}); errCode(out) != -32601 {
		t.Errorf("listen without resources: %v", out)
	}
}

func TestListenIsBounded(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	s.BeginListen = func() (func(), bool) { return nil, false }
	w, out := send(t, s, rpc{method: "subscriptions/listen", body: body(5, "subscriptions/listen", `{"notifications":{"resourceSubscriptions":["openidx://my/map"]}}`)})
	if w.Code != http.StatusTooManyRequests || errCode(out) == 0 {
		t.Errorf("a listen past the limit: %d %v", w.Code, out)
	}
}

// With a progress token and a client that reads a stream, a tool call
// reports its progress before its result, on the same response.
func TestProgress(t *testing.T) {
	s := &Server{Call: func(_ context.Context, call ToolCall) Outcome {
		call.Progress(0, 2, "checking the network")
		call.Progress(1, 2, "checking the tunnel")
		return Outcome{Result: agentic.Result{Content: "ok"}}
	}}
	w, _ := send(t, s, rpc{method: "tools/call", name: "explain_my_access",
		body: body(8, "tools/call", `{"name":"explain_my_access","arguments":{},"_meta":{"progressToken":"p1"}}`)})
	if w.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("progress answered %q", w.Header().Get("Content-Type"))
	}
	msgs := sseMessages(t, w.Body.String())
	if len(msgs) != 3 {
		t.Fatalf("messages = %v", msgs)
	}
	p := msgs[1]["params"].(map[string]any)
	if msgs[0]["method"] != "notifications/progress" || p["progressToken"] != "p1" || p["progress"] != float64(1) || p["total"] != float64(2) || p["message"] != "checking the tunnel" {
		t.Errorf("progress = %v", msgs[:2])
	}
	if msgs[2]["id"] != float64(8) || msgs[2]["result"].(map[string]any)["content"] == nil {
		t.Errorf("result = %v", msgs[2])
	}
	// Without a token the answer is plain JSON and Progress does nothing.
	w, _ = send(t, s, rpc{method: "tools/call", name: "explain_my_access", body: body(9, "tools/call", `{"name":"explain_my_access","arguments":{}}`)})
	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("no token answered %q", w.Header().Get("Content-Type"))
	}
}

// A quiet listen still writes now and then, so a proxy between the client
// and this server does not close it as idle.
func TestListenKeepsAlive(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	w, _ := send(t, s, rpc{method: "subscriptions/listen", body: body(2, "subscriptions/listen", `{"notifications":{"resourceSubscriptions":["openidx://my/map"]}}`)})
	if !strings.Contains(w.Body.String(), "\n: keep-alive\n") {
		t.Errorf("no keep-alive in a quiet listen: %q", w.Body.String())
	}
}

// A listen reads at most maxListenURIs of the resources it is asked for,
// found or not, once each.
func TestListenReadsABoundedList(t *testing.T) {
	var reads atomic.Int64
	s := &Server{
		Read:      func(context.Context, string) (string, bool) { reads.Add(1); return "", false },
		ListenFor: time.Millisecond,
	}
	uris := make([]string, 0, 1000)
	for i := 0; i < 1000; i++ {
		uris = append(uris, fmt.Sprintf("openidx://nope/%d", i%50))
	}
	raw, _ := json.Marshal(map[string]any{"notifications": map[string]any{"resourceSubscriptions": uris}})
	send(t, s, rpc{method: "subscriptions/listen", body: body(1, "subscriptions/listen", string(raw))})
	if n := reads.Load(); n > maxListenURIs {
		t.Errorf("%d reads for one listen", n)
	}
}

// deadlineWriter is a ResponseWriter whose connection has a write deadline,
// like the access service's (WriteTimeout), and that fails once it passes.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	mu       sync.Mutex
	deadline time.Time
	lifted   bool
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadline = t
	if t.IsZero() {
		d.lifted = true
	}
	return nil
}

func (d *deadlineWriter) Write(b []byte) (int, error) {
	d.mu.Lock()
	past := !d.deadline.IsZero() && time.Now().After(d.deadline)
	d.mu.Unlock()
	if past {
		return 0, errors.New("i/o timeout")
	}
	return d.ResponseRecorder.Write(b)
}

func (d *deadlineWriter) WriteString(s string) (int, error) { return d.Write([]byte(s)) }

func listenRequest(id int) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body(id, "subscriptions/listen",
		`{"notifications":{"resourceSubscriptions":["openidx://my/map"]}}`)))
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	req.Header.Set("Mcp-Method", "subscriptions/listen")
	return req
}

// A listen outlives the server's write timeout: before each write it moves
// the deadline a short way ahead, never clears it, so a client that stops
// reading cannot hold the listen open.
func TestListenLiftsTheWriteDeadline(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder(), deadline: time.Now().Add(20 * time.Millisecond)}
	s.ServeHTTP(w, listenRequest(4))
	if w.lifted {
		t.Fatal("the listen cleared its write deadline: a client that stops reading would hold it open")
	}
	w.mu.Lock()
	last := w.deadline
	w.mu.Unlock()
	if !last.After(time.Now()) || time.Until(last) > streamWriteTimeout+time.Second {
		t.Errorf("the last write deadline is %v from now, want a short one ahead", time.Until(last))
	}
	msgs := sseMessages(t, w.Body.String())
	if last := msgs[len(msgs)-1]; last["id"] != float64(4) {
		t.Errorf("the listen did not reach its end: %v", last)
	}
}

// failingWriter fails every write after the first n.
type failingWriter struct {
	*httptest.ResponseRecorder
	n atomic.Int64
}

func (f *failingWriter) Write(b []byte) (int, error) {
	if f.n.Add(-1) < 0 {
		return 0, errors.New("broken pipe")
	}
	return f.ResponseRecorder.Write(b)
}

func (f *failingWriter) WriteString(s string) (int, error) { return f.Write([]byte(s)) }

// A listen whose writes fail stops at once and gives its place back.
func TestListenStopsWhenItCannotWrite(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	s.ListenFor = 10 * time.Second
	released := make(chan struct{}, 1)
	s.BeginListen = func() (func(), bool) { return func() { released <- struct{}{} }, true }
	w := &failingWriter{ResponseRecorder: httptest.NewRecorder()}
	w.n.Store(1)
	start := time.Now()
	s.ServeHTTP(w, listenRequest(5))
	if time.Since(start) > 2*time.Second {
		t.Fatal("a listen that cannot write kept going")
	}
	select {
	case <-released:
	default:
		t.Error("the listen's place was not given back")
	}
}

// Only an explicit resources/read is reported to OnRead, never a poll.
func TestOnReadIsForExplicitReads(t *testing.T) {
	var content atomic.Value
	content.Store(`v1`)
	var alive atomic.Bool
	alive.Store(true)
	s := resourceServer(&content, &alive)
	var reads []string
	var mu sync.Mutex
	s.OnRead = func(_ context.Context, uri string) { mu.Lock(); reads = append(reads, uri); mu.Unlock() }
	send(t, s, rpc{method: "resources/read", name: "openidx://my/map", body: body(1, "resources/read", `{"uri":"openidx://my/map"}`)})
	send(t, s, rpc{method: "subscriptions/listen", body: body(2, "subscriptions/listen", `{"notifications":{"resourceSubscriptions":["openidx://my/map"]}}`)})
	mu.Lock()
	defer mu.Unlock()
	if len(reads) != 1 || reads[0] != "openidx://my/map" {
		t.Errorf("OnRead saw %v", reads)
	}
}
