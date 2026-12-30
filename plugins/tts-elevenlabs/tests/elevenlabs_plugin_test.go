// This file runs the ElevenLabs voice plugin in the real plugin runtime against
// a fake transport: it checks the request the plugin builds (host, path, key
// reference, body), that audio pieces are passed on as they arrive (including
// objects split across chunks), and how failures are reported.
//
// The tests live with the plugin in the registry repository but import
// falco/internal packages, which a separate module cannot do (Go's
// internal/ rule). tests/run.sh therefore copies this file and the plugin
// source into a falco checkout at the pinned ref and runs go test there;
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package bundled

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"falco/internal/httpegress"
	"falco/internal/pluginrt"
	"falco/internal/voice"
)

// pluginSource reads the plugin's JavaScript source from the directory the
// runner names in FALCO_PLUGIN_SRC_DIR, where it places each plugin's
// src/plugin.js as <id>.js.
func pluginSource(t *testing.T, id string) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, id+".js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// elTransport records the request and replies with a canned body in chunks.
type elTransport struct {
	status int
	chunks []string
	req    httpegress.Request
}

// Do records the request and returns the canned chunks as one body (used by
// the voice list, which is a plain request).
func (t *elTransport) Do(_ context.Context, r httpegress.Request) (*httpegress.Response, error) {
	t.req = r
	return &httpegress.Response{StatusCode: t.status, Headers: http.Header{}, Body: []byte(strings.Join(t.chunks, ""))}, nil
}

// DoStream records the request and returns the canned chunks one after another.
func (t *elTransport) DoStream(_ context.Context, r httpegress.Request) (*httpegress.StreamResponse, error) {
	t.req = r
	return &httpegress.StreamResponse{StatusCode: t.status, Headers: http.Header{},
		Body: io.NopCloser(strings.NewReader(strings.Join(t.chunks, "")))}, nil
}

var (
	elEngine     pluginrt.Engine
	elEngineErr  error
	elEngineOnce sync.Once
)

// runEL calls the plugin's speak operation and returns the emitted events and the output.
func runEL(t *testing.T, tr *elTransport, settings map[string]any, secrets []string) ([]map[string]any, map[string]any) {
	return runELOp(t, "speak", map[string]any{"text": "Hello there [laughs].", "voice": "rachel", "speed": 1.0}, tr, settings, secrets)
}

// runELOp calls any operation of the plugin with the given request fields.
func runELOp(t *testing.T, op string, req map[string]any, tr *elTransport, settings map[string]any, secrets []string) ([]map[string]any, map[string]any) {
	t.Helper()
	req["settings"], req["configured_secrets"] = settings, secrets
	elEngineOnce.Do(func() {
		elEngine, elEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if elEngineErr != nil {
		t.Fatal(elEngineErr)
	}
	var events []map[string]any
	call := pluginrt.Call{
		PluginID: "tts-elevenlabs", InstanceID: "i", Code: pluginSource(t, "tts-elevenlabs"), Operation: op,
		Request: req,
		Permissions: pluginrt.Permissions{Helpers: []string{"http", "log"},
			Destinations:   []pluginrt.ApprovedDestination{{Scheme: "https", Hostname: "api.elevenlabs.io", Port: 443}},
			SecretBindings: []pluginrt.SecretBinding{{Setting: "api_key", Scheme: "https", Hostname: "api.elevenlabs.io", Port: 443, Header: "xi-api-key"}}},
		Secrets: map[string]string{"api_key": "sk_test_key"},
		State:   pluginrt.NewMemoryStateStore(), HTTPClient: tr, Limits: voice.SpeakLimits(),
		OnEmit: func(raw json.RawMessage) error {
			var ev map[string]any
			_ = json.Unmarshal(raw, &ev)
			events = append(events, ev)
			return nil
		},
	}
	resp, err := elEngine.Call(context.Background(), call)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil {
		t.Fatalf("output: %v", err)
	}
	return events, out
}

// TestElevenLabsSpeak checks the request and the streamed audio, with an
// object split across two chunks.
func TestElevenLabsSpeak(t *testing.T) {
	a := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1, 2}, 100))
	b := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3, 4}, 50))
	first := `{"audio_base64":"` + a + `","alignment":null}` + "\n" + `{"audio_base64":"`
	second := b + `"}` + "\n"
	tr := &elTransport{status: 200, chunks: []string{first, second}}
	events, out := runEL(t, tr, map[string]any{"consent": true, "model": "eleven_v3"}, []string{"api_key"})
	if len(events) != 2 || events[0]["type"] != "audio" || events[0]["pcm_b64"] != a || events[1]["pcm_b64"] != b {
		t.Fatalf("events: %v", events)
	}
	if out["rate"] != float64(24000) {
		t.Fatalf("output: %v", out)
	}
	if tr.req.Method != "POST" || !strings.HasPrefix(tr.req.URL, "https://api.elevenlabs.io/v1/text-to-speech/21m00Tcm4TlvDq8ikWAM/stream/with-timestamps?output_format=pcm_24000") {
		t.Fatalf("url: %s", tr.req.URL)
	}
	if tr.req.Headers.Get("xi-api-key") != "sk_test_key" {
		t.Fatalf("key header not injected by the core: %v", tr.req.Headers)
	}
	var body map[string]any
	_ = json.Unmarshal(tr.req.Body, &body)
	if body["text"] != "Hello there [laughs]." || body["model_id"] != "eleven_v3" || len(body) != 3 {
		t.Fatalf("body sends more or less than expected: %s", tr.req.Body)
	}
}

// TestElevenLabsFailures checks the guards and the error mapping.
func TestElevenLabsFailures(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		chunks   []string
		settings map[string]any
		secrets  []string
		code     string
	}{
		{"no key", 200, nil, map[string]any{"consent": true}, nil, "unauthorized"},
		{"no consent", 200, nil, map[string]any{}, []string{"api_key"}, "not_agreed"},
		{"bad key", 401, []string{`{"detail":{"message":"Invalid API key"}}`}, map[string]any{"consent": true}, []string{"api_key"}, "unauthorized"},
		{"quota", 429, []string{`{"detail":"quota exceeded"}`}, map[string]any{"consent": true}, []string{"api_key"}, "rate_limited"},
		{"unknown voice", 404, []string{`{}`}, map[string]any{"consent": true}, []string{"api_key"}, "not_found"},
		{"no audio", 200, []string{`{"alignment":null}`}, map[string]any{"consent": true}, []string{"api_key"}, "bad_response"},
		{"error in 200", 200, []string{`{"detail":"nope"}`}, map[string]any{"consent": true}, []string{"api_key"}, "upstream"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := &elTransport{status: c.status, chunks: c.chunks}
			_, out := runEL(t, tr, c.settings, c.secrets)
			e, _ := out["error"].(map[string]any)
			if e == nil || e["code"] != c.code {
				t.Fatalf("got %v, want code %s", out, c.code)
			}
			if strings.Contains(string(mustJSON(out)), "sk_test_key") {
				t.Fatal("error leaks the key")
			}
		})
	}
}

// TestElevenLabsPlanAndCustomVoice checks that a plan restriction gets its own
// error, and that a voice id from the account is used as given.
func TestElevenLabsPlanAndCustomVoice(t *testing.T) {
	set, key := map[string]any{"consent": true}, []string{"api_key"}
	for _, c := range []struct {
		status int
		body   string
	}{{402, `{"detail":{"status":"payment_required","message":"This voice needs a paid plan"}}`}, {403, `{"detail":{"message":"Free users cannot use library voices via the API. Upgrade your plan."}}`}} {
		_, out := runEL(t, &elTransport{status: c.status, chunks: []string{c.body}}, set, key)
		if e, _ := out["error"].(map[string]any); e == nil || e["code"] != "plan_required" {
			t.Fatalf("status %d: %v", c.status, out)
		}
	}
	tr := &elTransport{status: 200, chunks: []string{`{"audio_base64":"AAAA"}`}}
	runELOp(t, "speak", map[string]any{"text": "Hi.", "voice": "Abc123_-xyZ", "speed": 1.0}, tr, set, key)
	if !strings.Contains(tr.req.URL, "/text-to-speech/Abc123_-xyZ/") {
		t.Fatalf("custom voice id not used: %s", tr.req.URL)
	}
	_, out := runELOp(t, "speak", map[string]any{"text": "Hi.", "voice": "../x", "speed": 1.0}, &elTransport{status: 200}, set, key)
	if e, _ := out["error"].(map[string]any); e == nil || e["code"] != "invalid_request" {
		t.Fatalf("odd voice id accepted: %v", out)
	}
}

// TestElevenLabsVoices checks the voice list request and its cleaned result.
func TestElevenLabsVoices(t *testing.T) {
	set, key := map[string]any{"consent": true}, []string{"api_key"}
	body := `{"voices":[{"voice_id":"Abc123xyz9","name":"Maya","labels":{"accent":"british","gender":"female","language":"en"}},{"name":"no id"}],"has_more":false}`
	tr := &elTransport{status: 200, chunks: []string{body}}
	_, out := runELOp(t, "voices", map[string]any{"search": "ma ya!?"}, tr, set, key)
	vs, _ := out["voices"].([]any)
	if len(vs) != 1 || vs[0].(map[string]any)["id"] != "Abc123xyz9" || !strings.Contains(vs[0].(map[string]any)["label"].(string), "Maya") {
		t.Fatalf("voices: %v", out)
	}
	if !strings.HasPrefix(tr.req.URL, "https://api.elevenlabs.io/v2/voices?") || !strings.Contains(tr.req.URL, "search=ma+ya") && !strings.Contains(tr.req.URL, "search=ma%20ya") {
		t.Fatalf("url: %s", tr.req.URL)
	}
	if tr.req.Headers.Get("xi-api-key") != "sk_test_key" || len(tr.req.Body) != 0 {
		t.Fatalf("request: %v %q", tr.req.Headers, tr.req.Body)
	}
	_, out = runELOp(t, "voices", map[string]any{}, &elTransport{status: 200}, map[string]any{}, key)
	if e, _ := out["error"].(map[string]any); e == nil || e["code"] != "not_agreed" {
		t.Fatalf("listed without agreement: %v", out)
	}
}

// mustJSON encodes a value for a substring check.
func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
