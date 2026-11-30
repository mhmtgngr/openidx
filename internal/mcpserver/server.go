// Package mcpserver is OpenIDX's Model Context Protocol endpoint: the
// Streamable HTTP transport of MCP 2026-07-28 (stateless, no initialize, no
// session), with server/discover and the tools methods.
//
// It holds no authority of its own. The caller authenticates the request and
// gives the server the tools that person may use (Tools) and the way to run
// one (Call), both bound to that person; the server only speaks the protocol:
// it checks the request-metadata headers against the body, refuses what this
// version does not do, and shapes results. A tool's output reaches the client
// exactly as the registry produced it: masked and fenced as data.
package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/openidx/openidx/internal/agentic"
)

// ProtocolVersion is the one revision this server speaks.
const ProtocolVersion = "2026-07-28"

// MaxBody bounds one request.
const MaxBody = 64 << 10

// metaVersion is the _meta key every request carries its protocol version in.
const metaVersion = "io.modelcontextprotocol/protocolVersion"

// metaCapabilities is the _meta key a request carries the client's
// capabilities in: with no handshake, each request says what its client does.
const metaCapabilities = "io.modelcontextprotocol/clientCapabilities"

// maxCompletions bounds one completion answer (the spec's own limit).
const maxCompletions = 100

// JSON-RPC error codes.
const (
	codeParse              = -32700
	codeInvalidRequest     = -32600
	codeMethodNotFound     = -32601
	codeInvalidParams      = -32602
	codeHeaderMismatch     = -32020
	codeUnsupportedVersion = -32022
)

// Tool is one tool as a client is told about it.
type Tool struct {
	Name        string
	Title       string
	Description string
	InputSchema json.RawMessage
	// ReadOnly says the tool changes nothing (readOnlyHint).
	ReadOnly bool
}

// ClientCaps is what a request's client says it can do, of what this server
// asks for.
type ClientCaps struct {
	// ElicitForm and ElicitURL are the two elicitation modes; a bare
	// "elicitation":{} is form only.
	ElicitForm, ElicitURL bool
}

// clientCaps reads the capabilities a request declares. Anything malformed
// declares nothing.
func clientCaps(meta map[string]any) ClientCaps {
	var c ClientCaps
	caps, _ := meta[metaCapabilities].(map[string]any)
	el, ok := caps["elicitation"].(map[string]any)
	if !ok {
		return c
	}
	_, form := el["form"]
	_, url := el["url"]
	c.ElicitForm = form || len(el) == 0
	c.ElicitURL = url
	return c
}

// InputResponse is the client's answer to one input request, on a retry.
type InputResponse struct {
	Action  string         `json:"action"`
	Content map[string]any `json:"content,omitempty"`
}

// ToolCall is one tools/call as Call sees it. Responses and State are set
// on a retry that answers an earlier input_required result; State is the
// client's echo and proves nothing by itself.
type ToolCall struct {
	Name      string
	Args      json.RawMessage
	Caps      ClientCaps
	Responses map[string]InputResponse
	State     string
	// Progress reports how far the call has come. It reaches the client
	// only when the request carried a progress token and the client reads a
	// stream; otherwise it does nothing. progress must increase.
	Progress func(progress, total float64, message string)
}

// Resource is one resource a client may read.
type Resource struct {
	URI, Name, Title, Description, MimeType string
}

// ResourceTemplate names a family of resources by an RFC 6570 template.
type ResourceTemplate struct {
	URITemplate, Name, Title, Description, MimeType string
}

// ElicitURL asks the person to open a page in their own browser.
type ElicitURL struct {
	URL, Message string
}

// Outcome is what a tool call comes to: a result, or (Input set) a request
// that the person do something first, with State to send back on the retry.
type Outcome struct {
	Result agentic.Result
	Input  map[string]ElicitURL
	State  string
}

// Prompt is a fixed starting point a person picks in their client.
type Prompt struct {
	Name, Title, Description string
	Arguments                []PromptArgument
	// Render is the prompt's text for the given arguments, every required
	// one present.
	Render func(args map[string]string) string
}

// PromptArgument is one argument a prompt takes.
type PromptArgument struct {
	Name, Description string
	Required          bool
}

// Server answers MCP requests for one authenticated person at a time: Tools
// and Call are bound to them by the caller, per request.
type Server struct {
	Name, Version string
	// Instructions is fixed text for the client's model.
	Instructions string
	// AllowedOrigins are the browser origins that may call; a request with
	// no Origin (a desktop or server client) is not a browser's.
	AllowedOrigins []string
	Tools          func(ctx context.Context) []Tool
	Call           func(ctx context.Context, call ToolCall) Outcome
	// Prompts are offered when there are any.
	Prompts []Prompt
	// Complete suggests values for a prompt's argument; nil offers no
	// completion.
	Complete func(ctx context.Context, prompt, argument, value string) []string

	// Resources lists the resources; Read reads one (found=false for a URI
	// this person has no resource at). Templates are listed as they are.
	Resources func(ctx context.Context) []Resource
	Templates []ResourceTemplate
	Read      func(ctx context.Context, uri string) (text string, found bool)
	// OnRead, when set, is told of each resources/read a client asks for
	// (not of a listen's polls), to audit it.
	OnRead func(ctx context.Context, uri string)

	// A subscriptions/listen stream re-reads its resources every PollEvery
	// and says when one changed. It ends after ListenFor, or as soon as Alive
	// says the caller's authority has ended. BeginListen, when set, admits a
	// listen (and returns its release) or refuses it as too many.
	PollEvery   time.Duration
	ListenFor   time.Duration
	Alive       func(ctx context.Context) bool
	BeginListen func() (release func(), ok bool)
}

// stream is a response sent as Server-Sent Events: the messages that belong
// to one request, then its result.
type stream struct {
	w       http.ResponseWriter
	mu      sync.Mutex
	started bool
	// ahead moves the write deadline streamWriteTimeout ahead before each
	// write, for a stream that outlives the server's own write timeout.
	ahead bool
}

// streamWriteTimeout bounds one write of a long-lived stream.
const streamWriteTimeout = 30 * time.Second

func (e *stream) extend() {
	if e.ahead {
		_ = http.NewResponseController(e.w).SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	}
}

func (e *stream) send(msg any) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		e.w.Header().Set("Content-Type", "text/event-stream")
		e.w.Header().Set("Cache-Control", "no-store")
		e.w.Header().Set("X-Accel-Buffering", "no")
		e.w.WriteHeader(http.StatusOK)
		e.started = true
	}
	raw, _ := json.Marshal(msg)
	e.extend()
	if _, err := fmt.Fprintf(e.w, "event: message\ndata: %s\n\n", raw); err != nil {
		return err
	}
	return http.NewResponseController(e.w).Flush()
}

// keepAlive writes an SSE comment, which a client ignores and a proxy
// counts as traffic.
func (e *stream) keepAlive() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.extend()
	if _, err := io.WriteString(e.w, ": keep-alive\n\n"); err != nil {
		return err
	}
	return http.NewResponseController(e.w).Flush()
}

// acceptsStream says whether the client reads an event stream.
func acceptsStream(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/event-stream")
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	// Result and Error mark a response, which a client must not send.
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string, data any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{Code: code, Message: msg, Data: data}})
}

func ok(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *Server) originAllowed(origin string) bool {
	if origin == "" {
		return true
	}
	for _, o := range s.AllowedOrigins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

// headerValue reads a request-metadata header, decoding the =?base64?…?= form.
func headerValue(r *http.Request, name string) (string, bool) {
	v := r.Header.Get(name)
	if inner, found := strings.CutPrefix(v, "=?base64?"); found {
		inner, found = strings.CutSuffix(inner, "?=")
		if !found {
			return "", false
		}
		raw, err := base64.StdEncoding.DecodeString(inner)
		if err != nil {
			return "", false
		}
		return string(raw), true
	}
	return v, true
}

// ServeHTTP is the single MCP endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		// This revision has no server stream to GET and no session to DELETE.
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.originAllowed(r.Header.Get("Origin")) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		fail(w, http.StatusBadRequest, nil, codeParse, "the request could not be read", nil)
		return
	}
	if len(raw) > MaxBody {
		fail(w, http.StatusRequestEntityTooLarge, nil, codeInvalidRequest, "the request is too large", nil)
		return
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		fail(w, http.StatusBadRequest, nil, codeInvalidRequest, "send one JSON-RPC message", nil)
		return
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		fail(w, http.StatusBadRequest, nil, codeParse, "the request is not JSON", nil)
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" || len(req.Result) > 0 || len(req.Error) > 0 {
		fail(w, http.StatusBadRequest, req.ID, codeInvalidRequest, "send a JSON-RPC request or notification", nil)
		return
	}
	var params struct {
		Name           string                   `json:"name"`
		Arguments      json.RawMessage          `json:"arguments"`
		Cursor         string                   `json:"cursor"`
		Meta           map[string]any           `json:"_meta"`
		InputResponses map[string]InputResponse `json:"inputResponses"`
		RequestState   string                   `json:"requestState"`
		URI            string                   `json:"uri"`
		Notifications  struct {
			ResourceSubscriptions []string `json:"resourceSubscriptions"`
		} `json:"notifications"`
		Ref struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"ref"`
		Argument struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"argument"`
	}
	if len(req.Params) > 0 && json.Unmarshal(req.Params, &params) != nil {
		fail(w, http.StatusBadRequest, req.ID, codeInvalidParams, "params must be an object", nil)
		return
	}

	// The headers say what the body says, or the request is refused: a proxy
	// or gateway that routes on them must not be told one thing while the
	// server does another.
	mismatch := func(what string) {
		fail(w, http.StatusBadRequest, req.ID, codeHeaderMismatch, what+" does not match the request body", nil)
	}
	if m, _ := headerValue(r, "Mcp-Method"); m != req.Method {
		mismatch("Mcp-Method")
		return
	}
	if req.Method == "tools/call" || req.Method == "prompts/get" || req.Method == "resources/read" {
		want := params.Name
		if req.Method == "resources/read" {
			want = params.URI
		}
		if n, okName := headerValue(r, "Mcp-Name"); !okName || n == "" || n != want {
			mismatch("Mcp-Name")
			return
		}
	}
	version := r.Header.Get("MCP-Protocol-Version")
	metaV, _ := params.Meta[metaVersion].(string)
	if version == "" || version != metaV {
		mismatch("MCP-Protocol-Version")
		return
	}
	if version != ProtocolVersion {
		fail(w, http.StatusBadRequest, req.ID, codeUnsupportedVersion, "unsupported protocol version",
			map[string]any{"supported": []string{ProtocolVersion}, "requested": version})
		return
	}

	if len(req.ID) == 0 {
		// A notification: nothing in this server waits on one.
		w.WriteHeader(http.StatusAccepted)
		return
	}

	ctx := r.Context()
	switch req.Method {
	case "server/discover":
		caps := map[string]any{"tools": map[string]any{}}
		if len(s.Prompts) > 0 {
			caps["prompts"] = map[string]any{}
		}
		if s.Complete != nil {
			caps["completions"] = map[string]any{}
		}
		if s.Read != nil {
			caps["resources"] = map[string]any{"subscribe": true, "listChanged": false}
		}
		ok(w, req.ID, map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{ProtocolVersion},
			"capabilities":      caps,
			"instructions":      s.Instructions,
			"_meta":             map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": s.Name, "version": s.Version}},
		})
	case "tools/list":
		tools := []map[string]any{}
		if s.Tools != nil {
			for _, t := range s.Tools(ctx) {
				entry := map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema,
					"annotations": map[string]any{"readOnlyHint": t.ReadOnly}}
				if t.Title != "" {
					entry["title"] = t.Title
				}
				tools = append(tools, entry)
			}
		}
		ok(w, req.ID, map[string]any{"resultType": "complete", "tools": tools})
	case "tools/call":
		if params.Name == "" || s.Call == nil {
			fail(w, http.StatusOK, req.ID, codeInvalidParams, "name a tool", nil)
			return
		}
		args := params.Arguments
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		var events *stream
		progress := func(float64, float64, string) {}
		if token, has := params.Meta["progressToken"]; has && token != nil && acceptsStream(r) {
			events = &stream{w: w}
			progress = func(done, total float64, message string) {
				p := map[string]any{"progressToken": token, "progress": done}
				if total > 0 {
					p["total"] = total
				}
				if message != "" {
					p["message"] = message
				}
				_ = events.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": p})
			}
		}
		out := s.Call(ctx, ToolCall{Name: params.Name, Args: args, Caps: clientCaps(params.Meta),
			Responses: params.InputResponses, State: params.RequestState, Progress: progress})
		if events != nil && events.started {
			if len(out.Input) > 0 {
				_ = events.send(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": inputRequired(out)})
				return
			}
			_ = events.send(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"resultType": "complete",
				"content":    []map[string]any{{"type": "text", "text": out.Result.Content}},
				"isError":    out.Result.IsError,
			}})
			return
		}
		if len(out.Input) > 0 {
			ok(w, req.ID, inputRequired(out))
			return
		}
		ok(w, req.ID, map[string]any{
			"resultType": "complete",
			"content":    []map[string]any{{"type": "text", "text": out.Result.Content}},
			"isError":    out.Result.IsError,
		})
	case "prompts/list":
		prompts := []map[string]any{}
		for _, p := range s.Prompts {
			args := []map[string]any{}
			for _, a := range p.Arguments {
				args = append(args, map[string]any{"name": a.Name, "description": a.Description, "required": a.Required})
			}
			prompts = append(prompts, map[string]any{"name": p.Name, "title": p.Title, "description": p.Description, "arguments": args})
		}
		ok(w, req.ID, map[string]any{"resultType": "complete", "prompts": prompts})
	case "prompts/get":
		s.getPrompt(w, req.ID, params.Name, params.Arguments)
	case "resources/list", "resources/templates/list", "resources/read", "subscriptions/listen":
		if s.Read == nil {
			fail(w, http.StatusNotFound, req.ID, codeMethodNotFound, "method not found", nil)
			return
		}
		switch req.Method {
		case "resources/list":
			list := []map[string]any{}
			if s.Resources != nil {
				for _, res := range s.Resources(ctx) {
					list = append(list, dropEmpty(map[string]any{"uri": res.URI, "name": res.Name, "title": res.Title,
						"description": res.Description, "mimeType": res.MimeType}))
				}
			}
			ok(w, req.ID, map[string]any{"resultType": "complete", "resources": list})
		case "resources/templates/list":
			list := []map[string]any{}
			for _, t := range s.Templates {
				list = append(list, dropEmpty(map[string]any{"uriTemplate": t.URITemplate, "name": t.Name, "title": t.Title,
					"description": t.Description, "mimeType": t.MimeType}))
			}
			ok(w, req.ID, map[string]any{"resultType": "complete", "resourceTemplates": list})
		case "resources/read":
			if s.OnRead != nil {
				s.OnRead(ctx, params.URI)
			}
			text, found := s.Read(ctx, params.URI)
			if !found {
				fail(w, http.StatusOK, req.ID, codeInvalidParams, "no such resource", map[string]any{"uri": params.URI})
				return
			}
			ok(w, req.ID, map[string]any{"resultType": "complete",
				"contents": []map[string]any{{"uri": params.URI, "mimeType": "application/json", "text": text}}})
		default:
			s.listen(ctx, w, req.ID, params.Notifications.ResourceSubscriptions)
		}
	case "completion/complete":
		if s.Complete == nil {
			fail(w, http.StatusNotFound, req.ID, codeMethodNotFound, "method not found", nil)
			return
		}
		var values []string
		if params.Ref.Type == "ref/prompt" {
			values = s.Complete(ctx, params.Ref.Name, params.Argument.Name, params.Argument.Value)
		}
		total := len(values)
		if len(values) > maxCompletions {
			values = values[:maxCompletions]
		}
		if values == nil {
			values = []string{}
		}
		ok(w, req.ID, map[string]any{"resultType": "complete",
			"completion": map[string]any{"values": values, "total": total, "hasMore": total > len(values)}})
	default:
		fail(w, http.StatusNotFound, req.ID, codeMethodNotFound, "method not found", nil)
	}
}

func inputRequired(out Outcome) map[string]any {
	reqs := map[string]any{}
	for key, e := range out.Input {
		reqs[key] = map[string]any{"method": "elicitation/create",
			"params": map[string]any{"mode": "url", "url": e.URL, "message": e.Message}}
	}
	result := map[string]any{"resultType": "input_required", "inputRequests": reqs}
	if out.State != "" {
		result["requestState"] = out.State
	}
	return result
}

func dropEmpty(m map[string]any) map[string]any {
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	return m
}

// maxListenURIs bounds the resources one listen watches.
const maxListenURIs = 20

// listen answers subscriptions/listen: an event stream that is acknowledged
// with the subscriptions agreed to (only resources this person has; no list
// changes, since lists here do not change), then carries one
// notifications/resources/updated each time a watched resource reads
// differently. It ends with a complete result after ListenFor, with
// notifications/cancelled when Alive says the caller may no longer listen,
// and quietly when the client goes away.
func (s *Server) listen(ctx context.Context, w http.ResponseWriter, id json.RawMessage, uris []string) {
	if s.BeginListen != nil {
		release, admitted := s.BeginListen()
		if !admitted {
			fail(w, http.StatusTooManyRequests, id, codeInvalidRequest, "too many listens; close one first", nil)
			return
		}
		if release != nil {
			defer release()
		}
	}
	var subID any
	_ = json.Unmarshal(id, &subID)
	meta := map[string]any{"io.modelcontextprotocol/subscriptionId": subID}
	last := map[string][32]byte{}
	agreed := []string{}
	tried := map[string]bool{}
	for _, uri := range uris {
		if len(tried) == maxListenURIs {
			break
		}
		if tried[uri] {
			continue
		}
		tried[uri] = true
		if text, found := s.Read(ctx, uri); found {
			last[uri] = sha256.Sum256([]byte(text))
			agreed = append(agreed, uri)
		}
	}
	// The server's write timeout is for answers, not for a stream that is
	// meant to stay open: each write moves this response's deadline a short
	// way ahead instead (stream.ahead), so a client that stops reading makes
	// a write fail and the listen end.
	events := &stream{w: w, ahead: true}
	if events.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
		"params": map[string]any{"_meta": meta, "notifications": map[string]any{"resourceSubscriptions": agreed}}}) != nil {
		return
	}

	poll, limit := s.PollEvery, s.ListenFor
	if poll <= 0 {
		poll = 15 * time.Second
	}
	if limit <= 0 {
		limit = 10 * time.Minute
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			_ = events.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"resultType": "complete", "_meta": meta}})
			return
		case <-tick.C:
			if !s.poll(ctx, poll, events, meta, subID, agreed, last) {
				return
			}
		}
	}
}

// poll is one round of a listen, bounded by its own interval: it checks the
// caller may still listen, keeps the stream alive and says which resources
// changed. False ends the listen (the caller's authority ended, or the client
// can no longer be written to).
func (s *Server) poll(parent context.Context, every time.Duration, events *stream, meta map[string]any, subID any,
	agreed []string, last map[string][32]byte) bool {
	ctx, cancel := context.WithTimeout(parent, every)
	defer cancel()
	if s.Alive != nil && !s.Alive(ctx) {
		_ = events.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled",
			"params": map[string]any{"requestId": subID, "reason": "the subscription has ended"}})
		return false
	}
	if events.keepAlive() != nil {
		return false
	}
	for _, uri := range agreed {
		text, found := s.Read(ctx, uri)
		sum := sha256.Sum256([]byte(text))
		if !found || sum == last[uri] {
			continue
		}
		last[uri] = sum
		if events.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/resources/updated",
			"params": map[string]any{"_meta": meta, "uri": uri}}) != nil {
			return false
		}
	}
	return true
}

// getPrompt answers prompts/get: an unknown prompt, a missing required
// argument or an argument that is not text is invalid params.
func (s *Server) getPrompt(w http.ResponseWriter, id json.RawMessage, name string, raw json.RawMessage) {
	var prompt *Prompt
	for i := range s.Prompts {
		if s.Prompts[i].Name == name {
			prompt = &s.Prompts[i]
		}
	}
	if prompt == nil {
		fail(w, http.StatusOK, id, codeInvalidParams, "no such prompt", nil)
		return
	}
	args := map[string]string{}
	if len(raw) > 0 && json.Unmarshal(raw, &args) != nil {
		fail(w, http.StatusOK, id, codeInvalidParams, "arguments are text", nil)
		return
	}
	for _, a := range prompt.Arguments {
		if a.Required && strings.TrimSpace(args[a.Name]) == "" {
			fail(w, http.StatusOK, id, codeInvalidParams, "missing argument "+a.Name, nil)
			return
		}
	}
	ok(w, id, map[string]any{"resultType": "complete", "description": prompt.Description,
		"messages": []map[string]any{{"role": "user", "content": map[string]any{"type": "text", "text": prompt.Render(args)}}}})
}

// ScopeAssistRead is the scope a token needs for the read tools.
const ScopeAssistRead = "assist:read"

// ScopeOperateRead and ScopeOperatePropose are the scopes of an operator's
// client: the operator read tools, and the tools that store a proposal for a
// person to approve in the console.
const (
	ScopeOperateRead    = "operate:read"
	ScopeOperatePropose = "operate:propose"
)

// ScopeAssistPrepare is the scope a token needs for the tools that prepare a
// card for the person to confirm in OpenIDX.
const ScopeAssistPrepare = "assist:prepare"

// EndpointPath is where access-service serves MCP.
const EndpointPath = "/api/v1/access/mcp"

// MetadataPath is where protected resource metadata lives (RFC 9728 §3).
const MetadataPath = "/.well-known/oauth-protected-resource"

// MetadataURL is the metadata address of a resource: the well-known path
// inserted between its origin and its path (RFC 9728 §3.1).
func MetadataURL(resource string) string {
	u, err := url.Parse(resource)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + MetadataPath + strings.TrimRight(u.Path, "/")
}
