// This file runs the SMTP plugin against a fake SMTP server over TLS: sending,
// attachments, header injection refusal, errors, unicode headers and reply
// threading. It lives with the plugin in the registry repository but imports
// falco/internal packages, which a separate module cannot do (Go's internal/
// rule); tests/run.sh therefore copies this file into the pinned falco
// checkout's internal/pluginrt package, where the test hook that trusts a
// test certificate (socketTLSConfig, testCert) still applies, and
// FALCO_PLUGIN_SRC_DIR names the directory holding the plugin sources.
package pluginrt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// fakeSMTP serves one session. rcptCode is the reply to RCPT TO and endReply
// the reply after the end-of-message dot (empty means close without answering).
// It returns the lines it received.
func fakeSMTP(conn net.Conn, cfg *tls.Config, rcptCode, endReply string, got *[]string) {
	tc := tls.Server(conn, cfg)
	defer tc.Close()
	if tc.Handshake() != nil {
		return
	}
	r := bufio.NewReader(tc)
	w := func(s string) { _, _ = tc.Write([]byte(s + "\r\n")) }
	w("220 fake ready")
	data := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		*got = append(*got, line)
		switch {
		case data:
			if line == "." {
				data = false
				if endReply == "" {
					return
				}
				w(endReply)
			}
		case strings.HasPrefix(line, "EHLO"):
			w("250-fake")
			w("250 AUTH PLAIN LOGIN")
		case strings.HasPrefix(line, "AUTH PLAIN"):
			if strings.HasSuffix(line, base64.StdEncoding.EncodeToString([]byte("\x00me\x00wrong"))) {
				w("535 bad credentials")
			} else {
				w("235 ok")
			}
		case strings.HasPrefix(line, "MAIL FROM"):
			w("250 ok")
		case strings.HasPrefix(line, "RCPT TO"):
			w(rcptCode)
		case line == "DATA":
			data = true
			w("354 go")
		case line == "QUIT":
			w("221 bye")
			return
		}
	}
}

// smtpReplyRef, when set by a test, is sent as the request's reply_ref.
var smtpReplyRef string

// runSMTPPlugin sends one message through the bundled plugin.
func runSMTPPlugin(t *testing.T, subject, password, rcptCode, endReply string) ([]string, string, error) {
	t.Helper()
	return runSMTPFiles(t, subject, password, rcptCode, endReply, nil, nil)
}

// runSMTPFiles also binds approved original bytes without changing runtime limits.
func runSMTPFiles(t *testing.T, subject, password, rcptCode, endReply string, files []map[string]any, data map[string][]byte) ([]string, string, error) {
	t.Helper()
	return runSMTPRequest(t, map[string]any{
		"recipients": []map[string]any{
			{"identifier": "bob@example.org", "name": "Bob \"B\" Müller", "role": "to"},
			{"identifier": "hidden@example.org", "role": "bcc"},
		},
		"subject":         subject,
		"body":            "Line one\n.\nlast",
		"idempotency_key": "abc-123",
		"reply_ref":       smtpReplyRef,
		"attachments":     files,
		"settings":        map[string]any{"from_address": "me@example.com", "username": "me"},
	}, password, rcptCode, endReply, data)
}


// smtpPluginSource reads the plugin's source from the directory the runner
// names in FALCO_PLUGIN_SRC_DIR, where it places each plugin's src/plugin.js
// as <id>.js.
func smtpPluginSource(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("FALCO_PLUGIN_SRC_DIR")
	if dir == "" {
		t.Fatal("FALCO_PLUGIN_SRC_DIR is not set; run this test through tests/run.sh in the registry repository")
	}
	data, err := os.ReadFile(filepath.Join(dir, "smtp.js"))
	if err != nil {
		t.Fatalf("read plugin source: %v", err)
	}
	return string(data)
}

// runSMTPRequest allows header fixtures to vary without changing transport limits.
func runSMTPRequest(t *testing.T, request map[string]any, password, rcptCode, endReply string, data map[string][]byte) ([]string, string, error) {
	t.Helper()
	code := smtpPluginSource(t)
	cert, pool := testCert(t, "mail.example.com")
	old := socketTLSConfig
	socketTLSConfig = func(host string) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: pool}
	}
	t.Cleanup(func() { socketTLSConfig = old })
	a, b := net.Pipe()
	var got []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		fakeSMTP(b, &tls.Config{Certificates: []tls.Certificate{cert}}, rcptCode, endReply, &got)
	}()
	d := &pipeDialer{conns: make(chan net.Conn, 1)}
	d.conns <- a
	resp, err := newTestEngine(t).Call(context.Background(), Call{
		PluginID: "smtp", InstanceID: "i", Code: code, Operation: "send",
		Request: request,
		Permissions: Permissions{
			Helpers:       []string{"tcp", "log", "crypto", "time"},
			Sockets:       []ApprovedSocket{{Name: "smtp", Hostname: "mail.example.com", Port: 465, Security: "tls"}},
			SocketSecrets: []string{"password"},
		},
		Secrets:        map[string]string{"password": password},
		AttachmentData: data,
		Dialer:         d,
		Limits:         Limits{Timeout: 10 * time.Second},
	})
	_ = a.Close()
	<-done
	return got, string(resp.Output), err
}

// TestSMTPMultipartStreamsOriginals checks byte-for-byte MIME at the size ceiling.
func TestSMTPMultipartStreamsOriginals(t *testing.T) {
	data := bytes.Repeat([]byte{0, 0xff, '\r', '\n', '.', 1, 0x80}, (20<<20)/7+1)[:20<<20]
	name := "résumé \"final\".bin"
	files := []map[string]any{
		{"token": "0", "name": name, "mime": "application/octet-stream", "size": len(data)},
		{"token": "1", "name": "empty.bin", "mime": "application/octet-stream", "size": 0},
	}
	lines, _, err := runSMTPFiles(t, "Report", "secret", "250 ok", "250 queued", files, map[string][]byte{"0": data})
	if err != nil {
		t.Fatal(err)
	}
	start, end := -1, -1
	for i, line := range lines {
		if line == "DATA" {
			start = i + 1
		}
		if start >= 0 && line == "." {
			end = i
			break
		}
	}
	if start < 0 || end < 0 {
		t.Fatal("no complete SMTP DATA")
	}
	message, err := mail.ReadMessage(strings.NewReader(strings.Join(lines[start:end], "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if message.Header.Get("Bcc") != "" {
		t.Fatal("Bcc leaked")
	}
	typ, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/mixed" {
		t.Fatalf("content type=%q %v", typ, err)
	}
	reader := multipart.NewReader(message.Body, params["boundary"])
	text, err := reader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, text))
	if err != nil || string(body) != "Line one\n.\nlast" {
		t.Fatalf("body=%q %v", body, err)
	}
	part, err := reader.NextPart()
	if err != nil || part.FileName() != name {
		t.Fatalf("attachment part=%v %v", part, err)
	}
	got, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("attachment changed: got %d bytes, %v", len(got), err)
	}
	part, err = reader.NextPart()
	if err != nil || part.FileName() != "empty.bin" {
		t.Fatalf("empty part=%v %v", part, err)
	}
	empty, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty file changed: %d bytes, %v", len(empty), err)
	}
	if _, err := reader.NextPart(); !errors.Is(err, io.EOF) {
		t.Fatalf("multipart did not close: %v", err)
	}
}

// TestSMTPAttachmentHeadersRejectInjection checks hostile metadata before connecting.
func TestSMTPAttachmentHeadersRejectInjection(t *testing.T) {
	for _, field := range []string{"name", "mime"} {
		t.Run(field, func(t *testing.T) {
			file := map[string]any{"token": "0", "name": "safe.bin", "mime": "application/octet-stream", "size": 1}
			file[field] = "bad\r\nBcc: other@example.org"
			_, _, err := runSMTPFiles(t, "Report", "secret", "250 ok", "250 ok", []map[string]any{file}, map[string][]byte{"0": {0}})
			if err == nil || !strings.Contains(err.Error(), "chan_invalid:") {
				t.Fatalf("injection accepted: %v", err)
			}
		})
	}
}

// TestAttachmentPartsRequireApprovedBytesAndTLS checks cross-call and range isolation.
func TestAttachmentPartsRequireApprovedBytesAndTLS(t *testing.T) {
	d := &callDispatcher{call: Call{AttachmentData: map[string][]byte{"approved": make([]byte, 114)}}}
	encoded, err := d.attachmentPart(&socketConn{secure: true},
		json.RawMessage(`{"attachment":"approved","offset":0,"length":114}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(encoded), "\r\n"), "\r\n") {
		if len(line) > 76 || strings.ContainsAny(line, "\r\n.") {
			t.Fatalf("unsafe MIME base64 line %q", line)
		}
	}
	for _, test := range []struct {
		secure bool
		value  string
	}{
		{false, `{"attachment":"approved","offset":0,"length":57}`},
		{true, `{"attachment":"other","offset":0,"length":57}`},
		{true, `{"attachment":"approved","offset":1,"length":57}`},
		{true, `{"attachment":"approved","offset":0,"length":1}`},
		{true, `{"attachment":"approved","offset":57,"length":58}`},
		{true, `{"attachment":"approved","offset":0,"length":58369}`},
		{true, `{"attachment":"approved","offset":0,"length":57,"path":"anything"}`},
	} {
		if _, err := d.attachmentPart(&socketConn{secure: test.secure}, json.RawMessage(test.value)); err == nil {
			t.Fatalf("accepted %s (secure=%v)", test.value, test.secure)
		}
	}
}

// TestSMTPPluginSends checks the envelope, the headers and that nothing in the
// subject can inject a header.
func TestSMTPPluginSends(t *testing.T) {
	got, out, err := runSMTPPlugin(t, "Héllo", "secret", "250 ok", "250 queued as X1")
	if err == nil && strings.Contains(out, "queued as X1") {
		all := strings.Join(got, "\n")
		for _, want := range []string{"MAIL FROM:<me@example.com>", "RCPT TO:<bob@example.org>", "RCPT TO:<hidden@example.org>", "Message-ID: <abc-123@example.com>"} {
			if !strings.Contains(all, want) {
				t.Errorf("missing %q in\n%s", want, all)
			}
		}
		if strings.Contains(all, "\nBcc:") {
			t.Errorf("bcc leaked into the headers:\n%s", all)
		}
		if !strings.Contains(all, "Subject: =?UTF-8?B?") {
			t.Errorf("subject not encoded:\n%s", all)
		}
		return
	}
	t.Fatalf("out=%s err=%v", out, err)
}

// TestSMTPPluginRefusesHeaderInjection checks a line break in the subject is
// refused before any connection is made.
func TestSMTPPluginRefusesHeaderInjection(t *testing.T) {
	_, _, err := runSMTPPlugin(t, "Hi\r\nBcc: evil@example.org", "secret", "250 ok", "250 ok")
	if err == nil || !strings.Contains(err.Error(), "chan_invalid:") {
		t.Fatalf("got %v", err)
	}
}

// TestSMTPPluginErrors checks each failure maps to the right adapter prefix.
func TestSMTPPluginErrors(t *testing.T) {
	cases := []struct{ name, password, rcpt, end, want string }{
		{"auth", "wrong", "250 ok", "250 ok", "chan_auth:"},
		{"rejected", "secret", "550 no such user", "250 ok", "chan_rejected:"},
		{"temporary", "secret", "451 try later", "250 ok", "chan_rate_limited:"},
		{"uncertain", "secret", "250 ok", "", "chan_uncertain:"},
		{"refused after data", "secret", "250 ok", "554 spam", "chan_rejected:"},
		{"temporary after data", "secret", "250 ok", "451 try later", "chan_rate_limited:"},
		{"unknown negative after data", "secret", "250 ok", "499 not accepted", "chan_server:"},
		{"unexpected success after data", "secret", "250 ok", "251 forwarded", "chan_uncertain:"},
		{"unexpected intermediate after data", "secret", "250 ok", "354 continue", "chan_uncertain:"},
		{"invalid class after data", "secret", "250 ok", "600 invalid", "chan_uncertain:"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := runSMTPPlugin(t, "Hi", c.password, c.rcpt, c.end)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %s, got %v", c.want, err)
			}
		})
	}
}

// Encoded words must fit RFC 2047, preserve UTF-8 boundaries and decode losslessly.
func TestSMTPPluginFoldsUnicodeHeaders(t *testing.T) {
	encodedWord := regexp.MustCompile(`=\?UTF-8\?B\?[^?]+\?=`)
	for _, test := range []struct {
		name   string
		prefix int
		char   string
	}{
		{"two-byte boundary", 44, "\u00e9"},
		{"three-byte boundary", 43, "\u754c"},
		{"four-byte boundary", 42, "\U0001f600"},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := strings.Repeat("a", test.prefix) + strings.TrimSpace(strings.Repeat(test.char+" Name ", 15))
			subject := name + strings.Repeat(" extra", 10)
			lines, _, err := runSMTPRequest(t, map[string]any{
				"subject": subject, "body": "Hello",
				"settings": map[string]any{"from_address": "me@example.com", "from_name": name, "username": "me"},
				"recipients": []map[string]any{
					{"identifier": "bob@example.org", "name": name, "role": "to"},
					{"identifier": "other@example.org", "name": name, "role": "to"},
					{"identifier": "copy@example.org", "name": name, "role": "cc"},
				},
			}, "secret", "250 ok", "250 queued", nil)
			if err != nil {
				t.Fatal(err)
			}
			start := slices.Index(lines, "DATA")
			if start < 0 {
				t.Fatal("no SMTP DATA")
			}
			for _, line := range lines[start+1:] {
				if line == "" {
					break
				}
				if len(line) > 76 {
					t.Errorf("header line has %d characters, want at most 76", len(line))
				}
			}
			message, err := mail.ReadMessage(strings.NewReader(strings.Join(lines[start+1:], "\r\n")))
			if err != nil {
				t.Fatal(err)
			}
			var decoder mime.WordDecoder
			for _, field := range []string{"Subject", "From", "To", "Cc"} {
				value := message.Header.Get(field)
				words := encodedWord.FindAllString(value, -1)
				if len(words) < 2 {
					t.Errorf("%s was not split into encoded words", field)
				}
				for _, word := range words {
					if len(word) > 75 {
						t.Errorf("%s encoded word has %d characters, want at most 75", field, len(word))
					}
					decoded, err := decoder.Decode(word)
					if err != nil || !utf8.ValidString(decoded) {
						t.Errorf("%s has a broken encoded word: %v", field, err)
					}
				}
			}
			if decoded, err := decoder.DecodeHeader(message.Header.Get("Subject")); err != nil || decoded != subject {
				t.Errorf("subject roundtrip = %q, %v", decoded, err)
			}
			for field, expected := range map[string][]string{
				"From": {"me@example.com"}, "To": {"bob@example.org", "other@example.org"}, "Cc": {"copy@example.org"},
			} {
				addresses, err := message.Header.AddressList(field)
				if err != nil || len(addresses) != len(expected) {
					t.Fatalf("%s addresses = %v, %v", field, addresses, err)
				}
				for i, address := range addresses {
					if address.Name != name || address.Address != expected[i] {
						t.Errorf("%s address changed: %+v", field, address)
					}
				}
			}
		})
	}
}

// TestSMTPPluginThreadsReplies checks a reply carries In-Reply-To and
// References, and that junk in the reference is ignored rather than sent.
func TestSMTPPluginThreadsReplies(t *testing.T) {
	smtpReplyRef = "<a@x.org> <b@x.org> not-an-id <c@x.org>\r\nBcc: evil@example.org"
	t.Cleanup(func() { smtpReplyRef = "" })
	got, _, err := runSMTPPlugin(t, "Re: Hi", "secret", "250 ok", "250 ok")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"In-Reply-To: <c@x.org>", "References: <a@x.org> <b@x.org> <c@x.org>"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "evil@example.org") {
		t.Errorf("injected text reached the headers:\n%s", all)
	}
}
