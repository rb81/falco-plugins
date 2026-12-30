// This file runs the TTS (Local) plugin's prepare operation in the real
// plugin runtime: it checks that markup the ear cannot use (code blocks,
// links, images, bare URLs, emphasis) is stripped, that whole sentences are
// packed into chunks of at most max_chunk_runes characters, that one
// overlong sentence is cut at spaces, and that the requested maximum is
// clamped to the supported range.
//
// The tests live with the plugin in the registry repository but import
// falco/internal packages, which a separate module cannot do (Go's
// internal/ rule). tests/run.sh therefore copies this file and the plugin
// source into a falco checkout at the pinned ref and runs go test there;
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package voice

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"falco/internal/pluginrt"
)

// ttsLocalSource reads the plugin's JavaScript source from the directory the
// runner names in FALCO_PLUGIN_SRC_DIR, where it places each plugin's
// src/plugin.js as <id>.js.
func ttsLocalSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "tts-local.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

var (
	ttsLocalEngine     pluginrt.Engine
	ttsLocalEngineErr  error
	ttsLocalEngineOnce sync.Once
)

// runTTSLocalPrepare calls the plugin's prepare operation with the given
// request fields and returns the chunks it answers with.
func runTTSLocalPrepare(t *testing.T, req map[string]any) []string {
	t.Helper()
	ttsLocalEngineOnce.Do(func() {
		ttsLocalEngine, ttsLocalEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if ttsLocalEngineErr != nil {
		t.Fatal(ttsLocalEngineErr)
	}
	call := pluginrt.Call{
		PluginID: "tts-local", InstanceID: "i", Code: ttsLocalSource(t), Operation: "prepare",
		Request:     req,
		Permissions: pluginrt.Permissions{Helpers: []string{"log"}},
		Limits:      pluginrt.Limits{Timeout: 5 * time.Second},
		State:       pluginrt.NewMemoryStateStore(),
	}
	resp, err := ttsLocalEngine.Call(context.Background(), call)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	var out struct {
		Chunks []string `json:"chunks"`
	}
	if err := json.Unmarshal(resp.Output, &out); err != nil {
		t.Fatalf("output: %v", err)
	}
	return out.Chunks
}

// ttsLocalWords joins the chunks and splits them into words, so tests can
// check that no word was lost or reordered.
func ttsLocalWords(chunks []string) []string {
	return strings.Fields(strings.Join(chunks, " "))
}

// TestTTSLocalPrepareStripsMarkup checks that code, links, images, bare URLs
// and emphasis markers never reach the speech engine, while the words they
// carried stay.
func TestTTSLocalPrepareStripsMarkup(t *testing.T) {
	text := "Here is **bold** and `code`.\n" +
		"```js\nlet x = 1;\n```\n" +
		"See [the docs](https://example.com) and https://example.org now.\n" +
		"![alt](img.png) All done."
	chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 400})
	joined := strings.Join(chunks, " ")
	for _, want := range []string{"bold", "code", "the docs", "All done"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	for _, unwanted := range []string{"```", "let x", "](", "https", "!", "**", "`", "img.png"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("chunk text still contains %q: %q", unwanted, joined)
		}
	}
}

// TestTTSLocalPreparePacksSentences checks that short sentences are packed
// into chunks that never exceed the requested maximum, without losing words.
func TestTTSLocalPreparePacksSentences(t *testing.T) {
	text := "One two three. Four five six. Seven eight nine. Ten eleven twelve. Thirteen fourteen."
	chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 40})
	if len(chunks) < 2 {
		t.Fatalf("expected the text to span several chunks, got %v", chunks)
	}
	for _, c := range chunks {
		if n := utf8.RuneCountInString(c); n == 0 || n > 40 {
			t.Errorf("chunk of %d runes exceeds the maximum of 40: %q", n, c)
		}
	}
	if got, want := ttsLocalWords(chunks), strings.Fields(text); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("words changed: got %v want %v", got, want)
	}
}

// TestTTSLocalPrepareCutsLongSentences checks that one sentence longer than
// the maximum is cut at spaces into pieces that each fit.
func TestTTSLocalPrepareCutsLongSentences(t *testing.T) {
	text := strings.TrimSpace(strings.Repeat("word ", 30))
	chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 40})
	if len(chunks) < 2 {
		t.Fatalf("expected the long sentence to be cut, got %v", chunks)
	}
	for _, c := range chunks {
		if n := utf8.RuneCountInString(c); n == 0 || n > 40 {
			t.Errorf("chunk of %d runes exceeds the maximum of 40: %q", n, c)
		}
	}
	if got, want := ttsLocalWords(chunks), strings.Fields(text); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("words changed: got %v want %v", got, want)
	}
}

// TestTTSLocalPrepareClampsMax checks the bounds of max_chunk_runes: below
// 40 the plugin uses 40, above 400 it uses 400, and a missing value falls
// back to 220.
func TestTTSLocalPrepareClampsMax(t *testing.T) {
	t.Run("minimum 40", func(t *testing.T) {
		text := "One two three four five six. Seven eight nine ten eleven twelve."
		chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 5})
		biggest := 0
		for _, c := range chunks {
			if n := utf8.RuneCountInString(c); n > 40 {
				t.Errorf("chunk of %d runes exceeds the clamped maximum of 40: %q", n, c)
			}
			if n := utf8.RuneCountInString(c); n > biggest {
				biggest = n
			}
		}
		if biggest <= 5 {
			t.Errorf("chunks look clamped to the requested 5, not to 40: %v", chunks)
		}
	})
	t.Run("maximum 400", func(t *testing.T) {
		// One 350-rune sentence fits a 400 maximum whole; the 220 default
		// would have cut it in two.
		text := strings.Repeat("a", 350)
		chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 10000})
		if len(chunks) != 1 || utf8.RuneCountInString(chunks[0]) != 350 {
			t.Errorf("expected one 350-rune chunk under the 400 clamp, got %v", chunks)
		}
	})
	t.Run("default 220", func(t *testing.T) {
		text := strings.Repeat("b", 300)
		chunks := runTTSLocalPrepare(t, map[string]any{"text": text})
		if len(chunks) < 2 {
			t.Fatalf("expected the 300-rune sentence to be cut at the 220 default, got %v", chunks)
		}
		total := 0
		for _, c := range chunks {
			if n := utf8.RuneCountInString(c); n > 220 {
				t.Errorf("chunk of %d runes exceeds the default maximum of 220", n)
			}
			total += utf8.RuneCountInString(c)
		}
		if total != 300 {
			t.Errorf("chunks hold %d runes, want 300", total)
		}
	})
}

// TestTTSLocalPrepareEmpty checks that empty and whitespace-only text
// produce no chunks.
func TestTTSLocalPrepareEmpty(t *testing.T) {
	for _, text := range []string{"", "   \n \t "} {
		if chunks := runTTSLocalPrepare(t, map[string]any{"text": text, "max_chunk_runes": 220}); len(chunks) != 0 {
			t.Errorf("text %q produced chunks %v", text, chunks)
		}
	}
}
