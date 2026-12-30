// This file runs the CalDAV plugin against a fake CalDAV server: reading one
// event, listing events in a time range with the agenda card, and the error
// mapping. It lives with the plugin in the registry repository but imports
// falco/internal packages, which a separate module cannot do (Go's internal/
// rule); tests/run.sh therefore copies this file into the pinned falco
// checkout and FALCO_PLUGIN_SRC_DIR names the directory holding the plugin
// sources.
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

// caldavSource reads the plugin's source from the directory the runner names
// in FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js as
// <id>.js.
func caldavSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "caldav.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// caldavRequest is one recorded HTTP request the plugin sent.
type caldavRequest struct {
	method string
	url    string
	header http.Header
	body   string
}

// caldavTransport answers the plugin's requests with the canned handler.
type caldavTransport struct {
	handler func(r caldavRequest) (int, http.Header, string)
	reqs    []caldavRequest
}

// Do answers a plain request and records it.
func (tr *caldavTransport) Do(_ context.Context, r httpegress.Request) (*httpegress.Response, error) {
	rec := caldavRequest{method: r.Method, url: r.URL, header: r.Headers, body: string(r.Body)}
	tr.reqs = append(tr.reqs, rec)
	status, h, body := tr.handler(rec)
	return &httpegress.Response{StatusCode: status, Headers: h, Body: []byte(body)}, nil
}

// DoStream is unused by this plugin but required by the interface.
func (tr *caldavTransport) DoStream(_ context.Context, r httpegress.Request) (*httpegress.StreamResponse, error) {
	rec := caldavRequest{method: r.Method, url: r.URL, header: r.Headers, body: string(r.Body)}
	tr.reqs = append(tr.reqs, rec)
	status, h, body := tr.handler(rec)
	return &httpegress.StreamResponse{StatusCode: status, Headers: h, Body: io.NopCloser(strings.NewReader(body))}, nil
}

var (
	caldavEngine     pluginrt.Engine
	caldavEngineErr  error
	caldavEngineOnce sync.Once
)

// caldavSettings is the request settings every call carries.
func caldavSettings() map[string]any {
	return map[string]any{"url": "https://cal.example.com/dav/", "username": "me"}
}

// runCaldav calls one plugin operation and returns its output, or the error.
func runCaldav(t *testing.T, tr *caldavTransport, op string, req map[string]any) (map[string]any, error) {
	t.Helper()
	caldavEngineOnce.Do(func() {
		caldavEngine, caldavEngineErr = pluginrt.NewWazeroEngine(context.Background(), pluginrt.WazeroConfig{})
	})
	if caldavEngineErr != nil {
		t.Fatal(caldavEngineErr)
	}
	req["settings"] = caldavSettings()
	resp, err := caldavEngine.Call(context.Background(), pluginrt.Call{
		PluginID: "caldav", InstanceID: "i", Code: caldavSource(t), Operation: op, Request: req,
		Permissions: pluginrt.Permissions{
			Helpers:      []string{"http", "log", "crypto", "time"},
			Destinations: []pluginrt.ApprovedDestination{{Scheme: "https", Hostname: "cal.example.com", Port: 443}},
			SecretBindings: []pluginrt.SecretBinding{
				{Setting: "password", Scheme: "https", Hostname: "cal.example.com", Port: 443, Header: "Authorization"},
			},
		},
		Secrets:    map[string]string{"password": "secret"},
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

// caldavEventICS is one stored calendar object the fake server returns.
const caldavEventICS = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n" +
	"UID:event-1@falco\r\nDTSTART:20260115T100000Z\r\nDTEND:20260115T110000Z\r\n" +
	"SUMMARY:Team sync\r\nLOCATION:Room 1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

// TestCaldavPluginGetEvent checks that one event is fetched with the account
// credentials and parsed into the neutral shape.
func TestCaldavPluginGetEvent(t *testing.T) {
	tr := &caldavTransport{handler: func(r caldavRequest) (int, http.Header, string) {
		if r.method != "GET" || r.url != "https://cal.example.com/dav/cal/e1.ics" {
			t.Errorf("unexpected request %s %s", r.method, r.url)
		}
		if r.header.Get("accept") != "text/calendar" {
			t.Errorf("accept header: %v", r.header)
		}
		// The password went as a Basic credential, never as a plain value.
		if !strings.HasPrefix(r.header.Get("authorization"), "Basic ") {
			t.Errorf("authorization header: %v", r.header)
		}
		h := http.Header{}
		h.Set("etag", `"e1"`)
		return 200, h, caldavEventICS
	}}
	out, err := runCaldav(t, tr, "get_event", map[string]any{"id": "/dav/cal/e1.ics"})
	if err != nil {
		t.Fatalf("get_event: %v", err)
	}
	ev := out["event"].(map[string]any)
	if ev["id"] != "/dav/cal/e1.ics" || ev["title"] != "Team sync" || ev["location"] != "Room 1" {
		t.Errorf("event: %v", ev)
	}
	if ev["start"] != "2026-01-15T10:00:00Z" || ev["end"] != "2026-01-15T11:00:00Z" {
		t.Errorf("event times: %v", ev)
	}
	if ev["etag"] != `"e1"` {
		t.Errorf("etag: %v", ev["etag"])
	}
}

// TestCaldavPluginListEvents checks the calendar-query request and that the
// multistatus reply becomes neutral events plus the agenda card.
func TestCaldavPluginListEvents(t *testing.T) {
	multistatus := `<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">` +
		`<d:response><d:href>/dav/cal/e1.ics</d:href><d:propstat><d:prop>` +
		`<d:getetag>"e1"</d:getetag><c:calendar-data>` + caldavEventICS + `</c:calendar-data>` +
		`</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`
	tr := &caldavTransport{handler: func(r caldavRequest) (int, http.Header, string) {
		if r.method != "REPORT" || r.url != "https://cal.example.com/dav/cal/" {
			t.Errorf("unexpected request %s %s", r.method, r.url)
		}
		if r.header.Get("depth") != "1" {
			t.Errorf("depth header: %v", r.header)
		}
		if !strings.Contains(r.body, "calendar-query") ||
			!strings.Contains(r.body, `start="20260101T000000Z"`) ||
			!strings.Contains(r.body, `end="20260201T000000Z"`) {
			t.Errorf("query body: %s", r.body)
		}
		return 207, http.Header{}, multistatus
	}}
	out, err := runCaldav(t, tr, "list_events", map[string]any{
		"calendar_id": "/dav/cal/", "range_start": "20260101T000000Z",
		"range_end": "20260201T000000Z", "limit": 50,
	})
	if err != nil {
		t.Fatalf("list_events: %v", err)
	}
	if out["truncated"] != false {
		t.Errorf("truncated: %v", out)
	}
	events := out["events"].([]any)
	if len(events) != 1 {
		t.Fatalf("events: %v", events)
	}
	ev := events[0].(map[string]any)
	if ev["title"] != "Team sync" || ev["start"] != "2026-01-15T10:00:00Z" {
		t.Errorf("event: %v", ev)
	}
	cards := out["cards"].([]any)
	if len(cards) != 1 || cards[0].(map[string]any)["template"] != "agenda" {
		t.Errorf("cards: %v", cards)
	}
}

// TestCaldavPluginErrorMapping checks the stable error prefixes the adapter
// maps: a missing object is cal_not_found, bad credentials cal_auth.
func TestCaldavPluginErrorMapping(t *testing.T) {
	for status, want := range map[int]string{404: "cal_not_found:", 401: "cal_auth:"} {
		tr := &caldavTransport{handler: func(r caldavRequest) (int, http.Header, string) {
			return status, http.Header{}, ``
		}}
		_, err := runCaldav(t, tr, "get_event", map[string]any{"id": "/dav/cal/e1.ics"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("status %d: expected %s error, got %v", status, want, err)
		}
	}
}
