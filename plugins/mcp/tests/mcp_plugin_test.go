// This file runs the MCP plugin against a fake Streamable HTTP server: tool
// listing on the modern stateless protocol, tool calls with bounded content,
// the legacy session handshake fallback, and the error mapping. It lives with
// the plugin in the registry repository but imports falco/internal packages,
// which a separate module cannot do (Go's internal/ rule); tests/run.sh
// therefore copies this file into the pinned falco checkout and
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package bundled

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"falco/internal/httpegress"
	"falco/internal/pluginrt"
)

// mcpSource reads the plugin's source from the directory the runner names in
// FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js as
// <id>.js.
func mcpSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "mcp.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// mcpRequest is one recorded HTTP request the plugin sent.
type mcpRequest struct {
	method string
	url    string
	header http.Header
	body   string
}

// mcpTransport answers the plugin's requests with the canned handler.
type mcpTransport struct {
	handler func(r mcpRequest) (int, http.Header, string)
	reqs    []mcpRequest
}

// Do answers a plain request (the plugin only streams, but the interface asks
// for both).
func (tr *mcpTransport) Do(_ context.Context, r httpegress.Request) (*httpegress.Response, error) {
	rec := mcpRequest{method: r.Method, url: r.URL, header: r.Headers, body: string(r.Body)}
	tr.reqs = append(tr.reqs, rec)
	status, h, body := tr.handler(rec)
	return &httpegress.Response{StatusCode: status, Headers: h, Body: []byte(body)}, nil
}

// DoStream answers a streaming request with the whole canned body at once.
func (tr *mcpTransport) DoStream(_ context.Context, r httpegress.Request) (*httpegress.StreamResponse, error) {
	rec := mcpRequest{method: r.Method, url: r.URL, header: r.Headers, body: string(r.Body)}
	tr.reqs = append(tr.reqs, rec)
	status, h, body := tr.handler(rec)
	return &httpegress.StreamResponse{StatusCode: status, Headers: h, Body: io.NopCloser(strings.NewReader(body))}, nil
}

var (
	mcpEngine     pluginrt.Engine
	mcpEngineErr  error
	mcpEngineOnce sync.Once
)

// runMCP calls one plugin operation and returns its output, or the error.
func runMCP(t *testing.T, tr *mcpTransport, op string, req map[string]any, withKey bool) (map[string]any, error) {
	t.Helper()
	mcpEngineOnce.Do(func() {
		mcpEngine, mcpEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if mcpEngineErr != nil {
		t.Fatal(mcpEngineErr)
	}
	perms := pluginrt.Permissions{
		Helpers:      []string{"http", "log"},
		Destinations: []pluginrt.ApprovedDestination{{Scheme: "https", Hostname: "mcp.example.com", Port: 443}},
	}
	secrets := map[string]string{}
	if withKey {
		perms.SecretBindings = []pluginrt.SecretBinding{{Setting: "api_key", Scheme: "https", Hostname: "mcp.example.com", Port: 443, Header: "x-api-key"}}
		secrets["api_key"] = "test-key"
	}
	resp, err := mcpEngine.Call(context.Background(), pluginrt.Call{
		PluginID: "mcp", InstanceID: "i", Code: mcpSource(t), Operation: op, Request: req,
		Permissions: perms, Secrets: secrets,
		State:      pluginrt.NewMemoryStateStore(),
		HTTPClient: tr,
		Limits:     pluginrt.Limits{Timeout: 10 * time.Second},
	})
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil {
		t.Fatalf("output: %v", err)
	}
	return out, nil
}

// mcpSettings is the request settings every call carries.
func mcpSettings() map[string]any {
	return map[string]any{"server_url": "https://mcp.example.com/mcp"}
}

// TestMCPPluginListToolsModern checks the stateless protocol: the request
// carries the modern version header, and the reply's tools come back neutral.
func TestMCPPluginListToolsModern(t *testing.T) {
	tr := &mcpTransport{handler: func(r mcpRequest) (int, http.Header, string) {
		if r.method != "POST" || r.url != "https://mcp.example.com/mcp" {
			t.Errorf("unexpected request %s %s", r.method, r.url)
		}
		if r.header.Get("mcp-protocol-version") != "2026-07-28" || r.header.Get("mcp-method") != "tools/list" {
			t.Errorf("missing modern headers: %v", r.header)
		}
		var msg map[string]any
		if err := json.Unmarshal([]byte(r.body), &msg); err != nil || msg["method"] != "tools/list" {
			t.Errorf("bad JSON-RPC body: %s", r.body)
		}
		return 200, http.Header{}, `{"jsonrpc":"2.0","id":1,"result":{"tools":[` +
			`{"name":"search","description":"Search the web","inputSchema":{"type":"object"}},` +
			`{"name":"fetch","description":"Fetch a page","inputSchema":{"type":"object"}}]}}`
	}}
	out, err := runMCP(t, tr, "list_tools", map[string]any{
		"settings": mcpSettings(), "has_api_key": true, "max_pages": 4, "max_tools": 100,
	}, true)
	if err != nil {
		t.Fatalf("list_tools: %v", err)
	}
	tools, ok := out["tools"].([]any)
	if !ok || len(tools) != 2 {
		t.Fatalf("tools: %v", out)
	}
	first := tools[0].(map[string]any)
	if first["name"] != "search" || first["description"] != "Search the web" {
		t.Errorf("first tool: %v", first)
	}
	if out["protocol_version"] != "2026-07-28" {
		t.Errorf("protocol_version: %v", out["protocol_version"])
	}
	// The api key went as the bound header, never as a plain value.
	if tr.reqs[0].header.Get("x-api-key") != "test-key" {
		t.Errorf("api key header: %v", tr.reqs[0].header)
	}
}

// TestMCPPluginCallToolBoundsContent checks that a tool call returns bounded
// neutral content: text is cut at max_bytes, other blocks keep only metadata.
func TestMCPPluginCallToolBoundsContent(t *testing.T) {
	long := strings.Repeat("x", 100)
	tr := &mcpTransport{handler: func(r mcpRequest) (int, http.Header, string) {
		if r.header.Get("mcp-method") != "tools/call" || r.header.Get("mcp-name") != "search" {
			t.Errorf("unexpected call headers: %v", r.header)
		}
		return 200, http.Header{}, `{"jsonrpc":"2.0","id":1,"result":{"content":[` +
			`{"type":"image","data":"` + strings.Repeat("A", 500) + `","mimeType":"image/png"},` +
			`{"type":"text","text":"` + long + `"}]}}`
	}}
	out, err := runMCP(t, tr, "call_tool", map[string]any{
		"settings": mcpSettings(), "has_api_key": false, "name": "search",
		"arguments": map[string]any{"q": "weather"}, "max_bytes": 10,
	}, false)
	if err != nil {
		t.Fatalf("call_tool: %v", err)
	}
	if out["truncated"] != true {
		t.Errorf("truncated: %v", out)
	}
	content := out["content"].([]any)
	if len(content) != 2 {
		t.Fatalf("content: %v", content)
	}
	// The image block keeps only its metadata, never its data.
	img := content[0].(map[string]any)
	if img["type"] != "image" {
		t.Errorf("second block: %v", img)
	}
	meta := img["meta"].(map[string]any)
	if meta["size"] != float64(500) || meta["mimeType"] != "image/png" {
		t.Errorf("image meta: %v", meta)
	}
	if _, leaked := img["data"]; leaked {
		t.Errorf("image data leaked: %v", img)
	}
	text := content[1].(map[string]any)["text"].(string)
	if len(text) > 10 {
		t.Errorf("text not bounded: %d chars", len(text))
	}
}

// TestMCPPluginLegacyFallback checks the session handshake: when the server
// rejects the modern protocol, the plugin initializes a legacy session and
// sends the session header on the following call.
func TestMCPPluginLegacyFallback(t *testing.T) {
	tr := &mcpTransport{handler: func(r mcpRequest) (int, http.Header, string) {
		var msg map[string]any
		_ = json.Unmarshal([]byte(r.body), &msg)
		switch msg["method"] {
		case "tools/list":
			if r.header.Get("mcp-protocol-version") == "2026-07-28" {
				// The server does not know the modern protocol.
				return 400, http.Header{}, `plain bad request`
			}
			if r.header.Get("mcp-session-id") != "abc123" {
				t.Errorf("missing session header: %v", r.header)
			}
			return 200, http.Header{}, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"legacy_tool"}]}}`
		case "initialize":
			h := http.Header{}
			h.Set("mcp-session-id", "abc123")
			return 200, h, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`
		case "notifications/initialized":
			return 200, http.Header{}, `{}`
		}
		t.Errorf("unexpected method %v", msg["method"])
		return 500, http.Header{}, ``
	}}
	out, err := runMCP(t, tr, "list_tools", map[string]any{
		"settings": mcpSettings(), "has_api_key": false, "max_pages": 4, "max_tools": 100,
	}, false)
	if err != nil {
		t.Fatalf("list_tools: %v", err)
	}
	if out["protocol_version"] != "2025-11-25" {
		t.Errorf("protocol_version: %v", out["protocol_version"])
	}
	tools := out["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "legacy_tool" {
		t.Errorf("tools: %v", tools)
	}
	if len(tr.reqs) != 4 {
		t.Errorf("expected modern attempt + initialize + initialized + list, got %d requests", len(tr.reqs))
	}
}

// TestMCPPluginErrorMapping checks the stable error prefixes the adapter maps.
func TestMCPPluginErrorMapping(t *testing.T) {
	tr := &mcpTransport{handler: func(r mcpRequest) (int, http.Header, string) {
		return 401, http.Header{}, `no`
	}}
	_, err := runMCP(t, tr, "list_tools", map[string]any{
		"settings": mcpSettings(), "has_api_key": false, "max_pages": 1, "max_tools": 10,
	}, false)
	if err == nil || !strings.Contains(err.Error(), "mcp_auth:") {
		t.Errorf("expected mcp_auth error, got %v", err)
	}
}
