// These tests run the zoho-calendar plugin through the real calendar
// adapter and the real OAuth broker against fake Zoho REST and Accounts
// servers over loopback. They prove the whole path: consent, token
// exchange, Bearer injection, and the calendar operations including
// invitations that Zoho sends itself.
//
// The tests live with the plugin in the registry repository but import
// falco/internal packages, which a separate module cannot do (Go's
// internal/ rule). tests/run.sh therefore copies this file and the plugin
// source into a falco checkout at the pinned ref and runs go test there;
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package calendar

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"falco/internal/contacts"
	"falco/internal/pluginmeta"
	"falco/internal/plugins"
	"falco/internal/secrets"
	"falco/internal/skills"
	"falco/internal/storage"
	"falco/internal/toolpolicy"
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

// fakeAccounts is a fake Zoho Accounts server: token endpoint and user info.
// profileCalls counts profile lookups so tests can prove the plugin never
// calls that endpoint anymore.
type fakeAccounts struct {
	mu           sync.Mutex
	grants       []string
	profileFails bool
	profileCalls int
}

func (f *fakeAccounts) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/oauth/v2/token":
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.grants = append(f.grants, r.Form.Get("grant_type"))
		f.mu.Unlock()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "ok" || r.Form.Get("client_id") != "cid" || r.Form.Get("client_secret") != "csecret" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"invalid_request"}`)
				return
			}
			fmt.Fprint(w, `{"access_token":"zoho-access-1","refresh_token":"zoho-refresh-1","expires_in":3600}`)
		case "refresh_token":
			if r.Form.Get("refresh_token") != "zoho-refresh-1" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":"invalid_grant"}`)
				return
			}
			fmt.Fprint(w, `{"access_token":"zoho-access-2","expires_in":3600}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"unsupported_grant_type"}`)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/oauth/user/info":
		f.mu.Lock()
		fails := f.profileFails
		f.profileCalls++
		f.mu.Unlock()
		if fails {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"INVALID_OAUTHSCOPE"}`)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer zoho-access-") {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_token"}`)
			return
		}
		fmt.Fprint(w, `{"Email":"me@example.com","FirstName":"Me"}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// fakeZohoAPI is a fake Zoho Calendar REST server. It checks the Bearer token
// on every call and stores events as JSON objects.
type fakeZohoAPI struct {
	mu         sync.Mutex
	events     map[string]map[string]any
	next       int
	token      string
	authSeen   []string
	lastCreate map[string]any
	lastUpdate map[string]any
	lastDelete map[string]any
	// skewStart shifts the stored start one hour later on create, simulating
	// a plugin that writes a different instant than requested.
	skewStart bool
	// objectError makes the events list fail with a 400 whose error field is
	// an object, as Zoho sometimes returns.
	objectError bool
}

func newFakeZohoAPI() *fakeZohoAPI {
	return &fakeZohoAPI{events: map[string]map[string]any{}, token: "zoho-access-1"}
}

func (f *fakeZohoAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	auth := r.Header.Get("Authorization")
	f.authSeen = append(f.authSeen, auth)
	if auth != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid_token"}`)
		return
	}
	const calPrefix = "/api/v1/calendars/cal-1/events"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/calendars":
		fmt.Fprint(w, `{"calendars":[{"uid":"cal-1","calname":"Work","description":"Main"}]}`)
	case r.Method == http.MethodGet && r.URL.Path == calPrefix:
		if f.objectError {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"code":"INVALID_QUERY","message":"range too wide"}}`)
			return
		}
		out := []map[string]any{}
		for _, e := range f.events {
			out = append(out, e)
		}
		json.NewEncoder(w).Encode(map[string]any{"events": out})
	case r.Method == http.MethodPost && r.URL.Path == calPrefix:
		var data map[string]any
		if err := json.Unmarshal([]byte(r.URL.Query().Get("eventdata")), &data); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"bad eventdata"}`)
			return
		}
		f.next++
		uid := fmt.Sprintf("evt-%d@zoho.com", f.next)
		data["uid"] = uid
		data["etag"] = fmt.Sprintf("e%d", f.next)
		// Zoho names the account as organizer on events it stores.
		data["organizer"] = "me@example.com"
		if f.skewStart {
			dt, _ := data["dateandtime"].(map[string]any)
			if st, _ := dt["start"].(string); st != "" {
				if parsed, err := time.Parse("20060102T150405Z", st); err == nil {
					dt["start"] = parsed.Add(time.Hour).Format("20060102T150405Z")
				}
			}
		}
		f.events[uid] = data
		f.lastCreate = data
		json.NewEncoder(w).Encode(map[string]any{"events": []map[string]any{data}})
	case strings.HasPrefix(r.URL.Path, calPrefix+"/"):
		uid := strings.TrimPrefix(r.URL.Path, calPrefix+"/")
		cur, ok := f.events[uid]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"resource-not-found"}`)
			return
		}
		switch r.Method {
		case http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"events": []map[string]any{cur}})
		case http.MethodPut:
			var data map[string]any
			if err := json.Unmarshal([]byte(r.URL.Query().Get("eventdata")), &data); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if data["etag"] != cur["etag"] {
				w.WriteHeader(http.StatusPreconditionFailed)
				fmt.Fprint(w, `{"error":"etag mismatch"}`)
				return
			}
			for k, v := range data {
				cur[k] = v
			}
			f.next++
			cur["etag"] = fmt.Sprintf("e%d", f.next+100)
			f.lastUpdate = data
			json.NewEncoder(w).Encode(map[string]any{"events": []map[string]any{cur}})
		case http.MethodDelete:
			var data map[string]any
			if err := json.Unmarshal([]byte(r.URL.Query().Get("eventdata")), &data); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if data["uid"] != uid || data["etag"] != cur["etag"] {
				w.WriteHeader(http.StatusPreconditionFailed)
				fmt.Fprint(w, `{"error":"etag mismatch"}`)
				return
			}
			f.lastDelete = data
			delete(f.events, uid)
			fmt.Fprint(w, `{}`)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// zohoFixture bundles the stores, the fake servers and a connected instance.
type zohoFixture struct {
	accounts    *fakeAccounts
	zoho        *fakeZohoAPI
	accountsSrv *httptest.Server
	zohoSrv     *httptest.Server
	store       *plugins.Store
	client      *Client
	db          *sql.DB
	contacts    *contacts.Store
}

// newZohoFixture builds a connected (or not) instance. accountEmail, when
// given, is stored as the optional account_email setting.
func newZohoFixture(t *testing.T, connect bool, accountEmail ...string) *zohoFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("linux key storage test")
	}
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "falco.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	keyDir := filepath.Join(dir, "keys")
	if err := os.Mkdir(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.Initialize(ctx, db, filepath.Join(keyDir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	store := plugins.NewStore(db, sec, skills.New(db))
	policy := toolpolicy.NewStore(db)

	accounts := &fakeAccounts{}
	accountsSrv := httptest.NewServer(accounts)
	t.Cleanup(accountsSrv.Close)
	zoho := newFakeZohoAPI()
	zohoSrv := httptest.NewServer(zoho)
	t.Cleanup(zohoSrv.Close)

	p, err := store.InstallBuiltInFiles(ctx, pluginSource(t, "zoho-calendar"), nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{
		"client_id":     "cid",
		"client_secret": "csecret",
		"accounts_url":  accountsSrv.URL,
		"api_base":      zohoSrv.URL + "/api/v1",
	}
	if len(accountEmail) > 0 && accountEmail[0] != "" {
		settings["account_email"] = accountEmail[0]
	}
	if _, err := store.CreateInstance(ctx, plugins.CreateInstanceInput{
		ID: "zoho", PluginID: p.ID, PluginVersion: p.Version, Name: "Zoho", Enabled: true, Deletable: true,
		Settings: settings,
		Access:   pluginmeta.AccessFull, ApprovePermissions: true, ApproveHTTPInsecure: true, ApprovePrivateNet: true,
	}); err != nil {
		t.Fatal(err)
	}
	book := contacts.New(db)
	c := New(testEngine, store, policy, Options{DB: db, Contacts: book, Mailer: &fakeMailer{}})
	if err := c.Sync(ctx, "zoho"); err != nil {
		t.Fatal(err)
	}
	f := &zohoFixture{accounts: accounts, zoho: zoho, accountsSrv: accountsSrv, zohoSrv: zohoSrv, store: store, client: c, db: db, contacts: book}
	if connect {
		f.connect(t)
	}
	return f
}

// connect runs the broker consent flow against the fake accounts server, the
// way the web callback does: the consent URL carries this server's own
// callback address, and the code returns with the state nonce.
func (f *zohoFixture) connect(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	callback := "http://127.0.0.1:8484" + plugins.OAuthCallbackPath
	raw, err := f.store.OAuthAuthorizationURL(ctx, "zoho", callback)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Query().Get("redirect_uri"); got != callback {
		t.Fatalf("consent url redirect_uri = %q, want %q", got, callback)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatalf("consent url carries no state: %s", raw)
	}
	if err := f.store.ExchangeOAuthCallback(ctx, "ok", state); err != nil {
		t.Fatal(err)
	}
}

// exec runs a tool through Execute as a worker would.
func (f *zohoFixture) exec(t *testing.T, name, args string) (string, error) {
	t.Helper()
	inst, err := f.store.GetInstance(context.Background(), "zoho")
	if err != nil {
		t.Fatal(err)
	}
	tools, err := Tools("zoho", inst.Name, inst.Access)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools {
		if tl.Name == name {
			return f.client.Execute(context.Background(), "w1", tl, []byte(args))
		}
	}
	t.Fatalf("unknown tool %s", name)
	return "", nil
}

func (f *zohoFixture) mustExec(t *testing.T, name, args string) string {
	t.Helper()
	out, err := f.exec(t, name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

// approveZoho marks an address as an approved contact for the zoho instance.
func approveZoho(t *testing.T, f *zohoFixture, addr string) {
	t.Helper()
	ctx := context.Background()
	d, _, err := f.contacts.Touch(ctx, "zoho-calendar", "zoho", "email", addr, "", contacts.SourceOutbound)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.contacts.SetDetail(ctx, d.ID, contacts.Approved, true); err != nil {
		t.Fatal(err)
	}
}

// TestZohoCalendarFlow drives the whole path: connect, list, create with an
// attendee (Zoho sends the invitation), read back, update, conflict, delete.
func TestZohoCalendarFlow(t *testing.T) {
	f := newZohoFixture(t, true, "me@example.com")

	// list_calendars maps the Zoho calendar to an adapter-safe id.
	out := payload(t, f.mustExec(t, OpListCalendars, `{}`))
	cals := out["calendars"].([]any)
	if len(cals) != 1 || cals[0].(map[string]any)["id"] != "/zoho/cal-1" {
		t.Fatalf("calendars: %v", out)
	}

	// Create with an attendee: the adapter's invitation gate runs, the probe
	// reports the account address from the account_email setting, and Zoho
	// receives the attendee in the write.
	approveZoho(t, f, "ann@example.com")
	created := payload(t, f.mustExec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Zoho Test","start":"2026-12-22T14:00:00+04:00","end":"2026-12-22T14:30:00+04:00","attendees":[{"email":"ann@example.com","name":"Ann"}]}`))
	ev := created["event"].(map[string]any)
	id, _ := ev["id"].(string)
	if !strings.HasSuffix(id, "/events/evt-1%40zoho.com") {
		t.Fatalf("created id: %v", ev)
	}
	if created["invitations"] != "sent by the calendar server" {
		t.Fatalf("invitations: %v", created)
	}
	if ev["start"] != "2026-12-22T10:00:00Z" || ev["organizer"] != "me@example.com" {
		t.Fatalf("created event: %v", ev)
	}
	// The fake Zoho received the attendee and the UTC-normalized times, with
	// the Bearer token the broker issued.
	f.zoho.mu.Lock()
	create := f.zoho.lastCreate
	authOK := len(f.zoho.authSeen) > 0 && f.zoho.authSeen[0] == "Bearer zoho-access-1"
	f.zoho.mu.Unlock()
	if !authOK {
		t.Fatalf("zoho saw auth headers %v", f.zoho.authSeen)
	}
	atts, _ := create["attendees"].([]any)
	if len(atts) != 1 || atts[0].(map[string]any)["email"] != "ann@example.com" {
		t.Fatalf("zoho received attendees: %v", create)
	}
	dt := create["dateandtime"].(map[string]any)
	if dt["start"] != "20261222T100000Z" || dt["end"] != "20261222T103000Z" {
		t.Fatalf("zoho received times: %v", dt)
	}

	// get_event reads the attendee and organizer back.
	back := payload(t, f.mustExec(t, OpGetEvent, `{"id":"`+id+`"}`))
	bev := back["event"].(map[string]any)
	if bev["organizer"] != "me@example.com" {
		t.Fatalf("get_event organizer: %v", bev)
	}
	batts := bev["attendees"].([]any)
	if len(batts) != 1 || batts[0].(map[string]any)["email"] != "ann@example.com" {
		t.Fatalf("get_event attendees: %v", bev)
	}
	etag, _ := bev["etag"].(string)

	// update_event changes the title and keeps the attendee; ownership passes
	// because the probe learned the account address.
	updated := payload(t, f.mustExec(t, OpUpdateEvent,
		`{"id":"`+id+`","etag":"`+etag+`","changes":{"title":"Zoho Test 2","attendees":[{"email":"ann@example.com"}]}}`))
	if updated["invitations"] != "sent by the calendar server" {
		t.Fatalf("update invitations: %v", updated)
	}
	if updated["event"].(map[string]any)["title"] != "Zoho Test 2" {
		t.Fatalf("updated event: %v", updated)
	}
	f.zoho.mu.Lock()
	upd := f.zoho.lastUpdate
	f.zoho.mu.Unlock()
	if upd["etag"] == nil || upd["dateandtime"] == nil {
		t.Fatalf("zoho received update: %v", upd)
	}

	// A stale etag is a conflict, and recurrence is refused as unsupported.
	if _, err := f.exec(t, OpUpdateEvent, `{"id":"`+id+`","etag":"stale","changes":{"title":"X"}}`); !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	if _, err := f.exec(t, OpUpdateEvent, `{"id":"`+id+`","changes":{"recurrence":"FREQ=WEEKLY"}}`); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("want unsupported, got %v", err)
	}

	// delete_event removes the event with its uid and etag.
	deleted := payload(t, f.mustExec(t, OpDeleteEvent, `{"id":"`+id+`"}`))
	if deleted["deleted"] != true || deleted["invitations"] != "sent by the calendar server" {
		t.Fatalf("delete: %v", deleted)
	}
	f.zoho.mu.Lock()
	del := f.zoho.lastDelete
	remaining := len(f.zoho.events)
	f.zoho.mu.Unlock()
	if del["uid"] != "evt-1@zoho.com" || del["etag"] == nil || remaining != 0 {
		t.Fatalf("zoho delete: %v remaining %d", del, remaining)
	}
}

// TestZohoNotConnected checks that an unconnected account fails as an auth
// error, not as a crash or a silent empty result.
func TestZohoNotConnected(t *testing.T) {
	f := newZohoFixture(t, false)
	_, err := f.exec(t, OpListCalendars, `{}`)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("want ErrAuth, got %v", err)
	}
}

// TestZohoForeignOrganizer checks the ownership gate with a real per-event
// organizer: an event organized by someone else refuses attendee changes with
// the not-organizer error, while plain reads still work.
func TestZohoForeignOrganizer(t *testing.T) {
	f := newZohoFixture(t, true, "me@example.com")
	f.zoho.mu.Lock()
	f.zoho.next++
	f.zoho.events["evt-9@zoho.com"] = map[string]any{
		"uid":       "evt-9@zoho.com",
		"etag":      "e9",
		"title":     "Theirs",
		"organizer": "other@example.com",
		"dateandtime": map[string]any{
			"start": "20261222T100000Z", "end": "20261222T103000Z", "timezone": "UTC",
		},
		"attendees": []map[string]any{{"email": "me@example.com", "status": "accepted"}},
	}
	f.zoho.mu.Unlock()
	approveZoho(t, f, "ann@example.com")

	id := "/zoho/cal-1/events/evt-9%40zoho.com"
	// Reading works and shows the real organizer.
	back := payload(t, f.mustExec(t, OpGetEvent, `{"id":"`+id+`"}`))
	if back["event"].(map[string]any)["organizer"] != "other@example.com" {
		t.Fatalf("organizer: %v", back)
	}
	// Changing attendees is refused as an authorization failure.
	_, err := f.exec(t, OpUpdateEvent, `{"id":"`+id+`","changes":{"attendees":[{"email":"ann@example.com"}]}}`)
	if !errors.Is(err, ErrNotOrganizer) {
		t.Fatalf("want ErrNotOrganizer, got %v", err)
	}
	// A plain title change does not need ownership.
	out := payload(t, f.mustExec(t, OpUpdateEvent, `{"id":"`+id+`","changes":{"title":"Renamed"}}`))
	if out["event"].(map[string]any)["title"] != "Renamed" {
		t.Fatalf("title update: %v", out)
	}
}

// TestZohoInviteWithoutProfileScope proves the write path needs no extra
// OAuth scope: with no account_email set and the Accounts profile endpoint
// failing (as it does when the grant lacks aaaserver.profile.READ), creating
// and updating an event with an attendee still works, Zoho sends the
// invitation itself, and the profile endpoint is never called.
func TestZohoInviteWithoutProfileScope(t *testing.T) {
	f := newZohoFixture(t, true) // no account_email on purpose
	f.accounts.mu.Lock()
	f.accounts.profileFails = true
	f.accounts.mu.Unlock()

	approveZoho(t, f, "ann@example.com")
	created := payload(t, f.mustExec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Invite","start":"2026-12-22T14:00:00Z","end":"2026-12-22T14:30:00Z","attendees":[{"email":"ann@example.com"}]}`))
	if created["invitations"] != "sent by the calendar server" {
		t.Fatalf("create invitations: %v", created)
	}
	ev := created["event"].(map[string]any)
	id, _ := ev["id"].(string)
	if ev["organizer"] != "me@example.com" {
		t.Fatalf("organizer comes from the event JSON: %v", ev)
	}
	etag, _ := ev["etag"].(string)

	// Updating attendees works too; with no known own address the server is
	// trusted as the authority on ownership.
	updated := payload(t, f.mustExec(t, OpUpdateEvent,
		`{"id":"`+id+`","etag":"`+etag+`","changes":{"attendees":[{"email":"ann@example.com"}]}}`))
	if updated["invitations"] != "sent by the calendar server" {
		t.Fatalf("update invitations: %v", updated)
	}

	// Reads keep working and the profile endpoint was never touched.
	list := payload(t, f.mustExec(t, OpListEvents,
		`{"calendar_id":"/zoho/cal-1","start":"2026-12-01","end":"2026-12-31"}`))
	if len(list["events"].([]any)) != 1 {
		t.Fatalf("list: %v", list)
	}
	f.accounts.mu.Lock()
	calls := f.accounts.profileCalls
	f.accounts.mu.Unlock()
	if calls != 0 {
		t.Fatalf("the plugin called the Accounts profile endpoint %d times", calls)
	}
}

// TestZohoAllDayAndList checks all-day events and range listing.
func TestZohoAllDayAndList(t *testing.T) {
	f := newZohoFixture(t, true)
	created := payload(t, f.mustExec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"All day","start":"2026-12-24","end":"2026-12-25"}`))
	ev := created["event"].(map[string]any)
	if ev["all_day"] != true || ev["start"] != "2026-12-24" || ev["end"] != "2026-12-25" {
		t.Fatalf("all-day event: %v", ev)
	}
	f.zoho.mu.Lock()
	dt := f.zoho.lastCreate["dateandtime"].(map[string]any)
	f.zoho.mu.Unlock()
	if dt["start"] != "20261224" || dt["end"] != "20261225" {
		t.Fatalf("zoho received all-day times: %v", dt)
	}
	list := payload(t, f.mustExec(t, OpListEvents,
		`{"calendar_id":"/zoho/cal-1","start":"2026-12-01","end":"2026-12-31"}`))
	events := list["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["title"] != "All day" {
		t.Fatalf("list: %v", list)
	}
}

// TestZohoWriteTimes covers the write-time contract end to end: local times
// plus a timezone are read in that zone (10:00 in Dubai is 06:00Z, not
// 10:00Z), explicit offsets are honored, bare local times are refused instead
// of being guessed as UTC, and a stored instant that differs from the
// requested one fails loudly.
func TestZohoWriteTimes(t *testing.T) {
	f := newZohoFixture(t, true)

	// The reported scenario: naive local times with an explicit timezone.
	// 10:00 in Asia/Dubai (+04:00) must be stored as 06:00Z.
	created := payload(t, f.mustExec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Dubai standup","start":"2026-12-22T10:00:00","end":"2026-12-22T10:15:00","timezone":"Asia/Dubai"}`))
	ev := created["event"].(map[string]any)
	if ev["start"] != "2026-12-22T06:00:00Z" || ev["end"] != "2026-12-22T06:15:00Z" {
		t.Fatalf("naive+timezone stored as %v %v, want 06:00Z-06:15Z", ev["start"], ev["end"])
	}
	id, _ := ev["id"].(string)
	f.zoho.mu.Lock()
	dt := f.zoho.lastCreate["dateandtime"].(map[string]any)
	f.zoho.mu.Unlock()
	if dt["start"] != "20261222T060000Z" || dt["end"] != "20261222T061500Z" {
		t.Fatalf("zoho received times: %v", dt)
	}

	// The round trip: get_event reads the same instant back, and delete works.
	back := payload(t, f.mustExec(t, OpGetEvent, `{"id":"`+id+`"}`))
	if back["event"].(map[string]any)["start"] != "2026-12-22T06:00:00Z" {
		t.Fatalf("get_event start: %v", back["event"])
	}
	deleted := payload(t, f.mustExec(t, OpDeleteEvent, `{"id":"`+id+`"}`))
	if deleted["deleted"] != true {
		t.Fatalf("delete: %v", deleted)
	}

	// The same instant written with an explicit offset lands identically.
	created = payload(t, f.mustExec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Offset form","start":"2026-12-22T10:00:00+04:00","end":"2026-12-22T10:15:00+04:00"}`))
	if created["event"].(map[string]any)["start"] != "2026-12-22T06:00:00Z" {
		t.Fatalf("offset form stored as %v", created["event"])
	}

	// A bare local time with no timezone is refused, never guessed as UTC.
	_, err := f.exec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Bare","start":"2026-12-22T10:00:00","end":"2026-12-22T10:15:00"}`)
	if !errors.Is(err, ErrInvalidArguments) || !strings.Contains(err.Error(), "never guesses") {
		t.Fatalf("bare local time: %v", err)
	}

	// An offset together with a timezone is refused as ambiguous.
	_, err = f.exec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Both","start":"2026-12-22T10:00:00+04:00","end":"2026-12-22T10:15:00+04:00","timezone":"Asia/Dubai"}`)
	if !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("offset+timezone: %v", err)
	}

	// An unknown zone is refused by name.
	_, err = f.exec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Mars","start":"2026-12-22T10:00:00","end":"2026-12-22T10:15:00","timezone":"Mars/Olympus"}`)
	if !errors.Is(err, ErrInvalidArguments) || !strings.Contains(err.Error(), "Mars/Olympus") {
		t.Fatalf("unknown zone: %v", err)
	}

	// Update shares the contract: local times plus a zone move the instant.
	up := payload(t, f.mustExec(t, OpUpdateEvent,
		`{"id":"`+created["event"].(map[string]any)["id"].(string)+`","changes":{"start":"2026-12-23T09:00:00","end":"2026-12-23T09:30:00","timezone":"Asia/Dubai"}}`))
	if up["event"].(map[string]any)["start"] != "2026-12-23T05:00:00Z" {
		t.Fatalf("update stored as %v", up["event"])
	}

	// A server that stores a different instant than requested fails loudly,
	// naming both times and the event, instead of reporting success.
	f.zoho.mu.Lock()
	f.zoho.skewStart = true
	f.zoho.mu.Unlock()
	_, err = f.exec(t, OpCreateEvent,
		`{"calendar_id":"/zoho/cal-1","title":"Skewed","start":"2026-12-22T10:00:00+04:00","end":"2026-12-22T10:15:00+04:00"}`)
	f.zoho.mu.Lock()
	f.zoho.skewStart = false
	f.zoho.mu.Unlock()
	if !errors.Is(err, ErrServer) {
		t.Fatalf("skewed write: want ErrServer, got %v", err)
	}
	if !strings.Contains(err.Error(), "2026-12-22T10:00:00+04:00") || !strings.Contains(err.Error(), "2026-12-22T07:00:00Z") {
		t.Fatalf("skewed write error does not name both instants: %v", err)
	}
}

// TestZohoObjectErrorDetail checks that a Zoho error body whose error field is
// an object reaches the worker as readable detail, not "[object Object]".
func TestZohoObjectErrorDetail(t *testing.T) {
	f := newZohoFixture(t, true)
	f.zoho.mu.Lock()
	f.zoho.objectError = true
	f.zoho.mu.Unlock()
	_, err := f.exec(t, OpListEvents,
		`{"calendar_id":"/zoho/cal-1","start":"2026-12-01","end":"2026-12-31"}`)
	if err == nil || strings.Contains(err.Error(), "[object Object]") {
		t.Fatalf("error detail lost: %v", err)
	}
	if !strings.Contains(err.Error(), "range too wide") {
		t.Fatalf("error does not carry Zoho's detail: %v", err)
	}
}
