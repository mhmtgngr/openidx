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
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/openidx/openidx/internal/agentic"
)

// ProtocolVersion is the one revision this server speaks.
const ProtocolVersion = "2026-07-28"

// MaxBody bounds one request.
const MaxBody = 64 << 10

// metaVersion is the _meta key every request carries its protocol version in.
const metaVersion = "io.modelcontextprotocol/protocolVersion"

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
	Call           func(ctx context.Context, name string, args json.RawMessage) agentic.Result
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
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Cursor    string          `json:"cursor"`
		Meta      map[string]any  `json:"_meta"`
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
	if req.Method == "tools/call" {
		if n, okName := headerValue(r, "Mcp-Name"); !okName || n == "" || n != params.Name {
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
		ok(w, req.ID, map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{ProtocolVersion},
			"capabilities":      map[string]any{"tools": map[string]any{}},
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
		res := s.Call(ctx, params.Name, args)
		ok(w, req.ID, map[string]any{
			"resultType": "complete",
			"content":    []map[string]any{{"type": "text", "text": res.Content}},
			"isError":    res.IsError,
		})
	default:
		fail(w, http.StatusNotFound, req.ID, codeMethodNotFound, "method not found", nil)
	}
}

// ScopeAssistRead is the scope a token needs for the read tools.
const ScopeAssistRead = "assist:read"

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
