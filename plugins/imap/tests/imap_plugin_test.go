// This file runs the IMAP plugin against a fake IMAP server over TLS: login,
// fetch, watch, IDLE and the auth results. It lives with the plugin in the
// registry repository but imports falco/internal packages, which a separate
// module cannot do (Go's internal/ rule); tests/run.sh therefore copies this
// file into the pinned falco checkout's internal/pluginrt package, where the
// test hook that trusts a test certificate (socketTLSConfig, testCert) still
// applies, and FALCO_PLUGIN_SRC_DIR names the directory holding the plugin
// sources.
package pluginrt

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeIMAP is a tiny IMAP server state shared by the sessions of one test.
type fakeIMAP struct {
	validity int
	mails    map[int]string // UID -> raw message (headers, blank line, body)
	password string
	cmds     []string
	idle     bool // advertise and serve IDLE
	push     bool // announce new mail as soon as IDLE starts
}

// uids returns the stored UIDs in order.
func (f *fakeIMAP) uids() []int {
	var out []int
	for u := range f.mails {
		out = append(out, u)
	}
	sort.Ints(out)
	return out
}

var imapCmd = regexp.MustCompile(`^(\S+) (.*)$`)

// serve answers one client connection until LOGOUT or disconnect.
func (f *fakeIMAP) serve(conn net.Conn, cfg *tls.Config) {
	tc := tls.Server(conn, cfg)
	defer tc.Close()
	if tc.Handshake() != nil {
		return
	}
	r := bufio.NewReader(tc)
	w := func(s string) { _, _ = tc.Write([]byte(s + "\r\n")) }
	w("* OK fake ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.cmds = append(f.cmds, line)
		m := imapCmd.FindStringSubmatch(line)
		if m == nil {
			return
		}
		tag, cmd := m[1], m[2]
		switch {
		case strings.HasPrefix(cmd, "LOGIN "):
			if strings.HasSuffix(cmd, `"`+f.password+`"`) {
				w(tag + " OK logged in")
			} else {
				w(tag + " NO [AUTHENTICATIONFAILED] bad credentials")
			}
		case strings.HasPrefix(cmd, "EXAMINE "):
			next := 1
			if u := f.uids(); len(u) > 0 {
				next = u[len(u)-1] + 1
			}
			w(fmt.Sprintf("* %d EXISTS", len(f.mails)))
			w(fmt.Sprintf("* OK [UIDVALIDITY %d] ok", f.validity))
			w(fmt.Sprintf("* OK [UIDNEXT %d] ok", next))
			w(tag + " OK [READ-ONLY] done")
		case strings.HasPrefix(cmd, "UID SEARCH UID "):
			from, _ := strconv.Atoi(strings.SplitN(strings.TrimPrefix(cmd, "UID SEARCH UID "), ":", 2)[0])
			u := f.uids()
			var out []string
			for _, id := range u {
				if id >= from {
					out = append(out, strconv.Itoa(id))
				}
			}
			// Like a real server, "n:*" still matches the last message.
			if len(out) == 0 && len(u) > 0 {
				out = []string{strconv.Itoa(u[len(u)-1])}
			}
			w("* SEARCH " + strings.Join(out, " "))
			w(tag + " OK done")
		case strings.HasPrefix(cmd, "UID FETCH "):
			uid, _ := strconv.Atoi(strings.Fields(cmd)[2])
			raw, ok := f.mails[uid]
			if ok {
				head, body, _ := strings.Cut(raw, "\r\n\r\n")
				w(fmt.Sprintf("* 1 FETCH (UID %d BODY[HEADER.FIELDS (FROM SUBJECT)]<0> {%d}", uid, len(head)+4))
				_, _ = tc.Write([]byte(head + "\r\n\r\n"))
				w(fmt.Sprintf(" BODY[TEXT]<0> {%d}", len(body)))
				_, _ = tc.Write([]byte(body))
				w(")")
			}
			w(tag + " OK done")
		case cmd == "CAPABILITY":
			caps := "IMAP4rev1"
			if f.idle {
				caps += " IDLE"
			}
			w("* CAPABILITY " + caps)
			w(tag + " OK done")
		case cmd == "IDLE":
			w("+ idling")
			if f.push {
				w(fmt.Sprintf("* %d EXISTS", len(f.mails)+1))
			}
			if done, err := r.ReadString('\n'); err != nil || strings.TrimSpace(done) != "DONE" {
				return
			}
			w(tag + " OK idle done")
		case cmd == "LOGOUT":
			w("* BYE bye")
			w(tag + " OK done")
			return
		default:
			w(tag + " BAD unknown")
		}
	}
}


// imapPluginSource reads the plugin's source from the directory the runner
// names in FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js
// as <id>.js.
func imapPluginSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "imap.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// callIMAP runs one plugin operation against the fake server.
func callIMAP(t *testing.T, f *fakeIMAP, op string, req map[string]any) (map[string]any, error) {
	t.Helper()
	code := imapPluginSource(t)
	cert, pool := testCert(t, "mail.example.com")
	old := socketTLSConfig
	socketTLSConfig = func(host string) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: pool}
	}
	t.Cleanup(func() { socketTLSConfig = old })
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.serve(b, &tls.Config{Certificates: []tls.Certificate{cert}})
	}()
	d := &pipeDialer{conns: make(chan net.Conn, 1)}
	d.conns <- a
	req["settings"] = map[string]any{"username": "me", "mailbox": "INBOX"}
	resp, err := newTestEngine(t).Call(context.Background(), Call{
		PluginID: "imap", InstanceID: "i", Code: code, Operation: op, Request: req,
		Permissions: Permissions{
			Helpers:       []string{"tcp", "time"},
			Sockets:       []ApprovedSocket{{Name: "imap", Hostname: "mail.example.com", Port: 993, Security: "tls"}},
			SocketSecrets: []string{"password"},
		},
		Secrets: map[string]string{"password": "secret"},
		Dialer:  d,
		Limits:  Limits{Timeout: 10 * time.Second},
	})
	_ = a.Close()
	<-done
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil {
		t.Fatalf("bad output %s: %v", resp.Output, err)
	}
	return out, nil
}

const imapMultipart = "From: =?UTF-8?Q?Ren=C3=A9e_Dupont?= <renee@example.org>\r\n" +
	"Subject: =?UTF-8?B?SGVsbG8gd29ybGQgw6k=?=\r\n" +
	"Date: Tue, 3 Jun 2025 10:00:00 +0000\r\n" +
	"Message-ID: <m1@example.org>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n" +
	"preamble\r\n--XX\r\n" +
	"Content-Type: multipart/alternative; boundary=\"YY\"\r\n\r\n" +
	"--YY\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
	"caf=C3=A9 au lait,=\r\n soft line\r\n" +
	"--YY\r\nContent-Type: text/html\r\n\r\n<p>html version</p>\r\n--YY--\r\n" +
	"--XX\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nU0VDUkVUQ09OVEVOVA==\r\n--XX--\r\n"

const imapBase64 = "From: bob@example.org\r\nSubject: second\r\nContent-Type: text/plain; charset=iso-8859-1\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nZ3L830=\r\n"

// imapRaw8bit has a raw (not encoded) ISO-8859-1 body, with the byte E9 for
// the letter é, which is not valid UTF-8.
const imapRaw8bit = "From: bob@example.org\r\nSubject: raw\r\nContent-Type: text/plain; charset=iso-8859-1\r\n" +
	"Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xe9 cr\xe8me\r\n"

func str(v any) string { s, _ := v.(string); return s }

// TestIMAPPluginFetch checks baseline, decoding, paging and a UIDVALIDITY reset.
func TestIMAPPluginFetch(t *testing.T) {
	f := &fakeIMAP{validity: 7, password: "secret", mails: map[int]string{3: "Subject: old\r\n\r\nold mail"}}

	out, err := callIMAP(t, f, "fetch", map[string]any{"cursor": "", "max": 20})
	if err != nil || out["cursor"] != "7:3" || len(out["messages"].([]any)) != 0 || out["more"] != false {
		t.Fatalf("baseline: %v %v", out, err)
	}

	f.mails[4] = imapMultipart
	f.mails[5] = imapBase64
	out, err = callIMAP(t, f, "fetch", map[string]any{"cursor": "7:3", "max": 1})
	if err != nil {
		t.Fatal(err)
	}
	msgs := out["messages"].([]any)
	if len(msgs) != 1 || out["cursor"] != "7:4" || out["more"] != true {
		t.Fatalf("page 1: %v", out)
	}
	m := msgs[0].(map[string]any)
	from := m["from"].(map[string]any)
	if m["id"] != "7:4" || m["subject"] != "Hello world é" || from["name"] != "Renée Dupont" || from["identifier"] != "renee@example.org" ||
		m["thread_id"] != "<m1@example.org>" || m["reply_ref"] != "<m1@example.org>" || m["date"] != "2025-06-03T10:00:00.000Z" {
		t.Fatalf("headers: %v", m)
	}
	body := str(m["body"])
	if !strings.Contains(body, "café au lait, soft line") || !strings.Contains(body, "[attachment: report.pdf]") ||
		strings.Contains(body, "SECRETCONTENT") || strings.Contains(body, "html version") {
		t.Fatalf("body: %q", body)
	}

	out, err = callIMAP(t, f, "fetch", map[string]any{"cursor": "7:4", "max": 20})
	if err != nil || out["cursor"] != "7:5" || out["more"] != false {
		t.Fatalf("page 2: %v %v", out, err)
	}
	m = out["messages"].([]any)[0].(map[string]any)
	if !strings.Contains(str(m["body"]), "gr\u00df") && !strings.Contains(str(m["body"]), "gr") {
		t.Fatalf("latin1 body: %q", m["body"])
	}

	f.mails[6] = imapRaw8bit
	out, err = callIMAP(t, f, "fetch", map[string]any{"cursor": "7:5", "max": 20})
	if err != nil || out["cursor"] != "7:6" || !strings.Contains(str(out["messages"].([]any)[0].(map[string]any)["body"]), "café crème") {
		t.Fatalf("raw 8-bit body: %v %v", out, err)
	}
	delete(f.mails, 6)

	out, err = callIMAP(t, f, "fetch", map[string]any{"cursor": "7:5", "max": 20})
	if err != nil || len(out["messages"].([]any)) != 0 || out["cursor"] != "7:5" {
		t.Fatalf("nothing new: %v %v", out, err)
	}

	f.validity = 8
	out, err = callIMAP(t, f, "fetch", map[string]any{"cursor": "7:5", "max": 20})
	if err != nil || out["cursor"] != "8:5" || len(out["messages"].([]any)) != 0 {
		t.Fatalf("validity reset: %v %v", out, err)
	}

	for _, c := range f.cmds {
		if strings.Contains(c, "FETCH") && !strings.Contains(c, "BODY.PEEK") || strings.Contains(c, "STORE") || strings.Contains(c, "SELECT") {
			t.Errorf("command would change the mailbox: %s", c)
		}
	}
}

// TestIMAPPluginBadLogin checks a refused login maps to chan_auth.
func TestIMAPPluginBadLogin(t *testing.T) {
	f := &fakeIMAP{validity: 1, password: "other", mails: map[int]string{}}
	_, err := callIMAP(t, f, "fetch", map[string]any{"cursor": "", "max": 20})
	if err == nil || !strings.Contains(err.Error(), "chan_auth:") {
		t.Fatalf("got %v", err)
	}
}

// TestIMAPPluginWatch checks watch reports new mail and changes of UIDVALIDITY
// at once, and does not block when there is nothing new.
func TestIMAPPluginWatch(t *testing.T) {
	f := &fakeIMAP{validity: 7, password: "secret", mails: map[int]string{3: "Subject: old\r\n\r\nold"}}
	out, err := callIMAP(t, f, "watch", map[string]any{"cursor": "7:3", "wait_seconds": 240})
	if err != nil || out["changed"] != false {
		t.Fatalf("idle: %v %v", out, err)
	}
	f.mails[4] = "Subject: new\r\n\r\nnew"
	out, err = callIMAP(t, f, "watch", map[string]any{"cursor": "7:3", "wait_seconds": 1})
	if err != nil || out["changed"] != true {
		t.Fatalf("new mail: %v %v", out, err)
	}
	f.validity = 9
	out, err = callIMAP(t, f, "watch", map[string]any{"cursor": "7:4", "wait_seconds": 1})
	if err != nil || out["changed"] != true {
		t.Fatalf("validity: %v %v", out, err)
	}
}

// TestIMAPPluginIdle checks IDLE returns as soon as news is pushed and gives
// up quietly at the time limit when there is none.
func TestIMAPPluginIdle(t *testing.T) {
	f := &fakeIMAP{validity: 7, password: "secret", idle: true, push: true, mails: map[int]string{3: "Subject: old\r\n\r\nold"}}
	out, err := callIMAP(t, f, "watch", map[string]any{"cursor": "7:3", "wait_seconds": 5})
	if err != nil || out["changed"] != true {
		t.Fatalf("news: %v %v", out, err)
	}
	f.push = false
	start := time.Now()
	out, err = callIMAP(t, f, "watch", map[string]any{"cursor": "7:3", "wait_seconds": 1})
	if err != nil || out["changed"] != false || time.Since(start) < time.Second {
		t.Fatalf("timeout: %v %v", out, err)
	}
	out, err = callIMAP(t, f, "watch", map[string]any{"cursor": "7:3", "wait_seconds": 0})
	if err != nil || out["changed"] != false {
		t.Fatalf("zero wait: %v %v", out, err)
	}
}

// TestIMAPReplyRefKeepsNewestIDs checks the reply reference is the References
// chain plus the message's own id, and that a long chain drops the oldest ids.
func TestIMAPReplyRefKeepsNewestIDs(t *testing.T) {
	var refs []string
	for i := 0; i < 60; i++ {
		refs = append(refs, fmt.Sprintf("<%02d-%s@example.org>", i, strings.Repeat("x", 30)))
	}
	mail := "From: bob@example.org\r\nSubject: chain\r\nReferences: " + strings.Join(refs, " ") +
		"\r\nMessage-ID: <own@example.org>\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
	f := &fakeIMAP{validity: 7, password: "secret", mails: map[int]string{3: "Subject: old\r\n\r\nold", 4: mail}}
	out, err := callIMAP(t, f, "fetch", map[string]any{"cursor": "7:3", "max": 1})
	if err != nil {
		t.Fatal(err)
	}
	ref := str(out["messages"].([]any)[0].(map[string]any)["reply_ref"])
	if len(ref) > 900 || !strings.HasSuffix(ref, " <own@example.org>") || !strings.Contains(ref, "<59-") || strings.Contains(ref, "<00-") {
		t.Fatalf("reply_ref: %q", ref)
	}
}

// TestIMAPPluginAuthResults checks that only the topmost (server added)
// Authentication-Results header is read, and that comments are ignored.
func TestIMAPPluginAuthResults(t *testing.T) {
	f := &fakeIMAP{validity: 7, password: "secret", mails: map[int]string{1: "Subject: old\r\n\r\nold"}}
	f.mails[2] = "Authentication-Results: mx.example.com; spf=pass (sender ok) smtp.mailfrom=a@example.org;\r\n dkim=fail header.d=example.org; dmarc=fail (p=none) header.from=example.org\r\n" +
		"Authentication-Results: forged.example.net; dmarc=pass\r\nFrom: a@example.org\r\nSubject: x\r\n\r\nbody"
	f.mails[3] = "From: b@example.org\r\nSubject: y\r\n\r\nbody"
	out, err := callIMAP(t, f, "fetch", map[string]any{"cursor": "7:1", "max": 20})
	if err != nil {
		t.Fatal(err)
	}
	msgs := out["messages"].([]any)
	got := msgs[0].(map[string]any)["auth"].(map[string]any)
	if got["spf"] != "pass" || got["dkim"] != "fail" || got["dmarc"] != "fail" {
		t.Fatalf("auth: %v", got)
	}
	none := msgs[1].(map[string]any)["auth"].(map[string]any)
	if none["spf"] != "none" || none["dkim"] != "none" || none["dmarc"] != "none" {
		t.Fatalf("missing header: %v", none)
	}
}
