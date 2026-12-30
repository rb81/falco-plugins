// This file runs the web scraper plugin against a fake record store: turning
// an HTML page into stored text parts, reading them back within a byte budget,
// replacing a re-fetched page, and the error mapping. It lives with the plugin
// in the registry repository but imports falco/internal packages, which a
// separate module cannot do (Go's internal/ rule); tests/run.sh therefore
// copies this file into the pinned falco checkout and FALCO_PLUGIN_SRC_DIR
// names the directory holding the plugin sources.
package bundled

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"falco/internal/pluginrt"
)

// scraperSource reads the plugin's source from the directory the runner names
// in FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js as
// <id>.js.
func scraperSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "web-scraper.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// scraperRecords is a map-backed record store for the plugin's pages
// collection, with the same shape as the real store's contract.
type scraperRecords struct {
	pages map[string]map[string]any
}

// Put stores one record's fields.
func (s *scraperRecords) Put(_ context.Context, collection, id string, fields map[string]any) error {
	if collection != "pages" {
		return os.ErrInvalid
	}
	s.pages[id] = fields
	return nil
}

// Get returns one record's fields.
func (s *scraperRecords) Get(_ context.Context, collection, id string) (map[string]any, bool, error) {
	f, ok := s.pages[id]
	return f, ok, nil
}

// Delete removes one record.
func (s *scraperRecords) Delete(_ context.Context, collection, id string) (bool, error) {
	_, ok := s.pages[id]
	delete(s.pages, id)
	return ok, nil
}

// List returns records after the given id, oldest first, up to limit.
func (s *scraperRecords) List(_ context.Context, collection, after string, limit int) ([]pluginrt.RecordEntry, error) {
	ids := make([]string, 0, len(s.pages))
	for id := range s.pages {
		if id > after {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]pluginrt.RecordEntry, 0, len(ids))
	for _, id := range ids {
		out = append(out, pluginrt.RecordEntry{ID: id, Fields: s.pages[id]})
	}
	return out, nil
}

var (
	scraperEngine     pluginrt.Engine
	scraperEngineErr  error
	scraperEngineOnce sync.Once
)

// runScraper calls one plugin operation and returns its output, or the error.
func runScraper(t *testing.T, store *scraperRecords, op string, req map[string]any) (map[string]any, error) {
	t.Helper()
	scraperEngineOnce.Do(func() {
		scraperEngine, scraperEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if scraperEngineErr != nil {
		t.Fatal(scraperEngineErr)
	}
	resp, err := scraperEngine.Call(context.Background(), pluginrt.Call{
		PluginID: "web-scraper", InstanceID: "i", Code: scraperSource(t), Operation: op, Request: req,
		Permissions: pluginrt.Permissions{Helpers: []string{"crypto"}},
		Records:     store,
		State:       pluginrt.NewMemoryStateStore(),
		Limits:      pluginrt.Limits{Timeout: 10 * time.Second},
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

// scraperHTML is a page with everything the extractor must handle: a title, a
// heading, a paragraph with an entity, a list, a link, and blocks that are
// never readable text.
const scraperHTML = `<html><head><title>Test &amp; Demo</title></head><body>` +
	`<h1>Hello</h1><p>First &amp; second.</p>` +
	`<script>var secret = 1;</script><style>.x{}</style>` +
	`<ul><li>One</li><li>Two</li></ul>` +
	`<p>See <a href="https://example.com/page">the page</a> now.</p>` +
	`</body></html>`

// TestScraperPluginFetchExtractsText checks that an HTML page becomes clean
// stored text: title and headings kept, script and style removed, entities
// decoded, links kept as label with address.
func TestScraperPluginFetchExtractsText(t *testing.T) {
	store := &scraperRecords{pages: map[string]map[string]any{}}
	out, err := runScraper(t, store, "fetch", map[string]any{
		"url": "https://example.com/page", "content_type": "text/html; charset=utf-8", "body": scraperHTML,
	})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if out["title"] != "Test & Demo" {
		t.Errorf("title: %v", out["title"])
	}
	id, _ := out["id"].(string)
	if len(id) != 32 {
		t.Errorf("id: %v", out["id"])
	}
	excerpt, _ := out["excerpt"].(string)
	for _, want := range []string{"# Hello", "First & second.", "- One", "the page (https://example.com/page)"} {
		if !strings.Contains(excerpt, want) {
			t.Errorf("excerpt missing %q: %q", want, excerpt)
		}
	}
	for _, unwanted := range []string{"<script", "secret", "<style", "<p>", "<li>"} {
		if strings.Contains(excerpt, unwanted) {
			t.Errorf("excerpt still contains %q: %q", unwanted, excerpt)
		}
	}
	if out["parts"] != float64(1) {
		t.Errorf("parts: %v", out["parts"])
	}
	if len(store.pages) != 1 {
		t.Errorf("stored records: %v", store.pages)
	}
}

// TestScraperPluginReadReturnsParts checks that a stored page reads back in
// order within the byte budget, and that an unknown id is read_not_found.
func TestScraperPluginReadReturnsParts(t *testing.T) {
	store := &scraperRecords{pages: map[string]map[string]any{}}
	fetched, err := runScraper(t, store, "fetch", map[string]any{
		"url": "https://example.com/page", "content_type": "text/html", "body": scraperHTML,
	})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	id := fetched["id"].(string)
	out, err := runScraper(t, store, "read", map[string]any{"id": id, "start": 1, "count": 4, "max_bytes": 131072})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if out["title"] != "Test & Demo" || out["total_parts"] != float64(1) {
		t.Errorf("read: %v", out)
	}
	parts := out["parts"].([]any)
	if len(parts) != 1 || !strings.Contains(parts[0].(map[string]any)["text"].(string), "Hello") {
		t.Errorf("parts: %v", parts)
	}
	// A tiny budget returns no parts rather than splitting a part.
	out, err = runScraper(t, store, "read", map[string]any{"id": id, "start": 1, "count": 4, "max_bytes": 1})
	if err != nil {
		t.Fatalf("read with tiny budget: %v", err)
	}
	if len(out["parts"].([]any)) != 0 {
		t.Errorf("tiny budget parts: %v", out["parts"])
	}
	// An unknown id is a stable not_found error.
	if _, err = runScraper(t, store, "read", map[string]any{"id": "nope", "start": 1}); err == nil ||
		!strings.Contains(err.Error(), "read_not_found:") {
		t.Errorf("unknown id: %v", err)
	}
}

// TestScraperPluginRefetchReplaces checks that fetching the same address again
// replaces the stored parts instead of leaving older, longer versions behind.
func TestScraperPluginRefetchReplaces(t *testing.T) {
	store := &scraperRecords{pages: map[string]map[string]any{}}
	req := map[string]any{"url": "https://example.com/page", "content_type": "text/plain", "body": strings.Repeat("word ", 50000)}
	first, err := runScraper(t, store, "fetch", req)
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if first["parts"].(float64) < 2 {
		t.Fatalf("expected several parts, got %v", first["parts"])
	}
	req["body"] = "short again"
	second, err := runScraper(t, store, "fetch", req)
	if err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if second["id"] != first["id"] {
		t.Errorf("id changed: %v vs %v", second["id"], first["id"])
	}
	if second["parts"] != float64(1) || len(store.pages) != 1 {
		t.Errorf("old parts survived: parts %v, records %d", second["parts"], len(store.pages))
	}
}

// TestScraperPluginErrorMapping checks the stable error prefixes: a fetch
// without a body is read_invalid, a page with no readable text read_unsupported.
func TestScraperPluginErrorMapping(t *testing.T) {
	store := &scraperRecords{pages: map[string]map[string]any{}}
	if _, err := runScraper(t, store, "fetch", map[string]any{"url": "https://example.com/x", "content_type": "text/html"}); err == nil ||
		!strings.Contains(err.Error(), "read_invalid:") {
		t.Errorf("missing body: %v", err)
	}
	if _, err := runScraper(t, store, "fetch", map[string]any{
		"url": "https://example.com/x", "content_type": "text/html", "body": "<script>only</script>",
	}); err == nil || !strings.Contains(err.Error(), "read_unsupported:") {
		t.Errorf("no readable text: %v", err)
	}
}
