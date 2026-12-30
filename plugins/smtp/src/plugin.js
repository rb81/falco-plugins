/*
---
id: smtp
name: Email (SMTP)
version: 1.4.0
author: Rakan Brahedni
author_url: https://github.com/rb81
published: "2026-12-16"
licence: Apache-2.0
adapter: channel
purpose: Send email through any SMTP server with a user name and password, using a TLS connection only.
identifiers: [email]
replies: true
attachments: true
calendar_mail: true
sender_setting: from_address
pair_group: email
permissions:
  helpers: [tcp, log, crypto, time]
  sockets:
    - name: smtp
      host_setting: host
      port_setting: port
      security_setting: security
  socket_secrets: [password]
settings:
  - name: host
    label: SMTP server
    help: For example smtp.example.com.
    type: string
    required: true
  - name: port
    label: Port
    help: Usually 465 for "TLS" or 587 for "STARTTLS".
    type: integer
    required: true
    min: 1
    max: 65535
    default: 465
  - name: security
    label: Connection security
    help: Plain, unencrypted connections are not supported.
    type: enum
    options: [tls, starttls]
    required: true
    default: tls
  - name: username
    label: User name
    type: string
    required: true
    shared: true
  - name: password
    label: Password or app password
    type: secret
    required: true
    shared: true
  - name: from_address
    label: From address
    help: The address messages are sent from.
    type: string
    required: true
  - name: from_name
    label: From name
    help: Optional display name.
    type: string
    required: false
skill: |
  This channel sends email with a plain-text body and optional original file
  references from Library, chat attachments or artifacts (8 files, 20 MiB total).
  Never provide file paths or bytes. Give each recipient an email address and
  optionally a name and a role (to, cc or bcc). At least one recipient must be
  "to". Messages to people who are not yet approved contacts are held until the
  user approves them, so tell the user when a message is waiting. Never put
  secrets in a message. If a send is reported as uncertain, do not send it again;
  ask the user to check.
---
*/

// This plugin sends email over SMTP (RFC 5321) with a TLS-protected socket. The
// Go channel adapter validates every request before it gets here, so this file
// only translates the adapter's neutral message shape into an SMTP
// conversation. It checks the inputs again anyway, because a header injected
// here would be sent in the user's name.
//
// Operation (the request carries {settings, recipients, subject, body,
// idempotency_key}):
//   send -> {provider_ref}
// A request may also carry reply_ref: the space separated <message ids> of the
// conversation being answered. The last one becomes In-Reply-To and all of them
// References, so mail programs keep the reply in the same thread.
// Optional attachments contain {token, name, mime, size}. Tokens authorize
// bounded host-side base64 writes for this call, never arbitrary file access.
// The password never reaches this code. The core writes it into the AUTH
// command itself, and only after TLS is active.
//
// Errors are thrown with a stable prefix the adapter maps to a clear error:
//   chan_auth:, chan_rejected:, chan_unsupported:, chan_malformed:,
//   chan_rate_limited:, chan_server:, chan_uncertain:, chan_invalid:
// chan_uncertain is used once the end of the message was sent and no clear
// answer came back, because the message may or may not have been delivered.

const MAX_REPLY_LINES = 100;
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// fail throws an error with a stable, machine readable prefix.
function fail(kind, msg) {
  throw new Error('chan_' + kind + ': ' + msg);
}

// short makes a bounded one-line string for error messages.
function short(v, n) {
  const s = String(v === undefined || v === null ? '' : v).replace(/[\r\n\t]+/g, ' ');
  return s.length > n ? s.slice(0, n) + '...' : s;
}

// ---------------------------------------------------------------- text

// utf8Bytes returns the UTF-8 bytes of a string as an array of numbers.
function utf8Bytes(s) {
  let bin;
  try {
    bin = unescape(encodeURIComponent(s));
  } catch (e) {
    fail('invalid', 'the text is not valid Unicode');
  }
  const out = new Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// base64 encodes an array of bytes.
function base64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = bytes[i + 1], c = bytes[i + 2];
    out += B64[a >> 2] + B64[((a & 3) << 4) | ((b === undefined ? 0 : b) >> 4)];
    out += b === undefined ? '=' : B64[((b & 15) << 2) | ((c === undefined ? 0 : c) >> 6)];
    out += c === undefined ? '=' : B64[c & 63];
  }
  return out;
}

// wrap breaks a long base64 string into lines of 76 characters.
function wrap(s) {
  const lines = [];
  for (let i = 0; i < s.length; i += 76) lines.push(s.slice(i, i + 76));
  return lines.join('\r\n');
}

// header rejects injected line breaks and encodes non-ASCII text as RFC 2047 words.
function header(value) {
  const v = String(value);
  if (/[\r\n\0]/.test(v)) fail('invalid', 'a header contains a line break');
  if (!/[^\x20-\x7e]/.test(v)) return v;
  const bytes = utf8Bytes(v), words = [];
  for (let start = 0; start < bytes.length;) {
    // 45 bytes encode to a 72-character word; never split a UTF-8 character.
    let end = Math.min(start + 45, bytes.length);
    while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
    words.push('=?UTF-8?B?' + base64(bytes.slice(start, end)) + '?=');
    start = end;
  }
  return words.join(' ');
}

// foldHeader wraps at existing spaces without splitting encoded words or addresses.
function foldHeader(value) {
  const words = value.split(' ');
  let out = words[0], column = out.length;
  for (const word of words.slice(1)) {
    if (column + 1 + word.length > 76) {
      out += '\r\n ';
      column = 1;
    } else {
      out += ' ';
      column++;
    }
    out += word;
    column += word.length;
  }
  return out;
}

// displayName makes a name safe to put before an address in a header.
function displayName(name) {
  const n = String(name || '').trim();
  if (!n) return '';
  if (/[^\x20-\x7e]/.test(n)) return header(n) + ' ';
  return '"' + n.replace(/[\\"]/g, '\\$&') + '" ';
}

// plainAddress checks an address is a simple local@domain and returns it. The
// adapter already did a stricter check; this one stops anything that could
// break the SMTP envelope or a header.
function plainAddress(a) {
  const s = String(a || '');
  if (!/^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9.-]+$/.test(s) || s.length > 254) {
    fail('invalid', 'not a plain email address: ' + short(s, 60));
  }
  return s;
}

// rfcDate formats the current time as an RFC 5322 date in UTC.
function rfcDate() {
  const d = new Date(time.now());
  const p = (n) => String(n).padStart(2, '0');
  return DAYS[d.getUTCDay()] + ', ' + d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + ' ' + d.getUTCFullYear() +
    ' ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds()) + ' +0000';
}

// ---------------------------------------------------------------- SMTP

// reply reads one SMTP reply (possibly several lines) and returns
// {code, lines, text}.
async function reply(c) {
  const lines = [];
  for (;;) {
    if (lines.length >= MAX_REPLY_LINES) fail('malformed', 'the server reply is too long');
    const line = await c.readLine();
    const m = /^(\d{3})([ -])(.*)$/.exec(line);
    if (!m) fail('malformed', 'unexpected server reply: ' + short(line, 80));
    lines.push(m[3]);
    if (m[2] === ' ') return { code: Number(m[1]), lines, text: short(lines.join(' '), 160) };
  }
}

// expect checks a reply code and maps a failure to an adapter error.
function expect(r, ok, what) {
  if (ok.includes(r.code)) return r;
  if (r.code === 535 || r.code === 534 || r.code === 530) fail('auth', 'the server refused the login: ' + r.text);
  if (r.code === 421 || r.code === 450 || r.code === 451 || r.code === 452) fail('rate_limited', what + ': ' + r.text);
  if (r.code >= 500) fail('rejected', what + ' (' + r.code + '): ' + r.text);
  fail('server', what + ' (' + r.code + '): ' + r.text);
}

// command sends one line and reads the reply.
async function command(c, line, ok, what) {
  await c.write(line + '\r\n');
  return expect(await reply(c), ok, what);
}

// ---------------------------------------------------------------- message

// buildMessage turns the adapter's message into RFC 5322 text.
function buildMessage(req, from, domain, boundary) {
  const rec = req.recipients;
  const list = (role) => rec.filter((r) => r.role === role)
    .map((r) => displayName(r.name) + '<' + plainAddress(r.identifier) + '>').join(', ');
  const key = String(req.idempotency_key || '').replace(/[^A-Za-z0-9-]/g, '').slice(0, 64) ||
    Array.from(crypto.randomBytes(12)).map((b) => b.toString(16).padStart(2, '0')).join('');
  const h = [
    'Date: ' + rfcDate(),
    'From: ' + displayName(req.settings.from_name) + '<' + from + '>',
    'To: ' + list('to'),
  ];
  if (rec.some((r) => r.role === 'cc')) h.push('Cc: ' + list('cc'));
  h.push('Subject: ' + header(req.subject || ''));
  h.push('Message-ID: <' + key + '@' + domain + '>');
  const ids = String(req.reply_ref || '').match(/<[^<>\s\x00-\x1f\x7f]{1,250}>/g) || [];
  if (ids.length > 0) {
    h.push('In-Reply-To: ' + ids[ids.length - 1]);
    h.push('References: ' + ids.slice(-10).join(' '));
  }
  h.push('MIME-Version: 1.0');
  if (req.calendar) {
    // An invitation: a readable text part plus the calendar part (RFC 6047).
    const cal = String(req.calendar.ics || '').replace(/\r?\n/g, '\r\n');
    const method = String(req.calendar.method || '');
    if (!/^(REQUEST|CANCEL)$/.test(method)) fail('invalid', 'unknown calendar method');
    const alt = 'falco_alt_' + key;
    h.push('Content-Type: multipart/alternative; boundary="' + alt + '"');
    return h.map(foldHeader).join('\r\n') + '\r\n\r\n' +
      '--' + alt + '\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
      wrap(base64(utf8Bytes(String(req.body || '')))) + '\r\n' +
      '--' + alt + '\r\nContent-Type: text/calendar; charset=utf-8; method=' + method +
      '\r\nContent-Transfer-Encoding: base64\r\n\r\n' + wrap(base64(utf8Bytes(cal))) + '\r\n' +
      '--' + alt + '--\r\n';
  }
  if (boundary) {
    h.push('Content-Type: multipart/mixed; boundary="' + boundary + '"');
    return h.map(foldHeader).join('\r\n') + '\r\n\r\n--' + boundary + '\r\n' +
      'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
      wrap(base64(utf8Bytes(String(req.body || '')))) + '\r\n';
  }
  h.push('Content-Type: text/plain; charset=utf-8');
  h.push('Content-Transfer-Encoding: base64');
  // The base64 body has no dots at the start of a line, so no dot-stuffing is needed.
  return h.map(foldHeader).join('\r\n') + '\r\n\r\n' + wrap(base64(utf8Bytes(String(req.body || '')))) + '\r\n';
}

// checkedFiles rejects unsafe metadata before any network connection is opened.
function checkedFiles(value) {
  const files = value === undefined || value === null ? [] : value;
  if (!Array.isArray(files) || files.length > 8) fail('invalid', 'at most 8 attachments are allowed');
  let total = 0;
  for (const f of files) {
    if (!f || typeof f.token !== 'string' || !/^[0-9]{1,2}$/.test(f.token) ||
        typeof f.name !== 'string' || !f.name.trim() || /[\x00-\x1f\x7f/\\]/.test(f.name) ||
        utf8Bytes(f.name).length > 255 ||
        typeof f.mime !== 'string' || !/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(f.mime) ||
        f.mime.length > 255 || !Number.isSafeInteger(f.size) || f.size < 0 || f.size > 20 * 1024 * 1024) {
      fail('invalid', 'invalid attachment metadata');
    }
    total += f.size;
  }
  if (total > 20 * 1024 * 1024) fail('invalid', 'attachments exceed 20 MiB in total');
  return files;
}

// filenameParameter preserves UTF-8 filenames using RFC 2231 parameter encoding.
function filenameParameter(name) {
  return "filename*=UTF-8''" + encodeURIComponent(name).replace(/['()*]/g,
    (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

// writeFiles streams approved chunks through the host without growing the JS heap.
async function writeFiles(c, files, boundary) {
  for (const f of files) {
    await c.write('\r\n--' + boundary + '\r\nContent-Type: ' + f.mime +
      '\r\nContent-Disposition: attachment;\r\n ' + filenameParameter(f.name) +
      '\r\nContent-Transfer-Encoding: base64\r\n\r\n');
    for (let offset = 0; offset < f.size; offset += 57 * 1024) {
      await c.write({ attachment: f.token, offset, length: Math.min(57 * 1024, f.size - offset) });
    }
  }
  await c.write('\r\n--' + boundary + '--\r\n');
}

// send runs one complete SMTP session.
async function send(req) {
  const s = req.settings || {};
  const from = plainAddress(s.from_address);
  const domain = from.slice(from.indexOf('@') + 1);
  if (!Array.isArray(req.recipients) || req.recipients.length === 0) fail('invalid', 'no recipients');
  for (const r of req.recipients) {
    if (r.role !== 'to' && r.role !== 'cc' && r.role !== 'bcc') fail('invalid', 'unknown recipient role');
    plainAddress(r.identifier);
  }
  const files = checkedFiles(req.attachments);
  if (req.calendar && files.length) fail('invalid', 'an invitation cannot carry attachments');
  const boundary = files.length ? 'falco_' + Array.from(crypto.randomBytes(18))
    .map((b) => b.toString(16).padStart(2, '0')).join('') : '';
  const message = buildMessage(req, from, domain, boundary);

  let c;
  try {
    c = await tcp.open({ socket: 'smtp' });
  } catch (e) {
    fail('server', 'could not connect: ' + short(e && e.message || e, 160));
  }
  let sent = false; // true once writing the end-of-message marker is attempted
  try {
    expect(await reply(c), [220], 'greeting');
    let caps = await command(c, 'EHLO ' + domain, [250], 'EHLO');
    if (!c.secure) {
      if (!caps.lines.some((l) => /^STARTTLS$/i.test(l))) fail('unsupported', 'the server does not offer STARTTLS');
      await command(c, 'STARTTLS', [220], 'STARTTLS');
      await c.startTLS();
      caps = await command(c, 'EHLO ' + domain, [250], 'EHLO');
    }
    const auth = caps.lines.find((l) => /^AUTH[ =]/i.test(l));
    if (!auth || !/\bPLAIN\b/i.test(auth)) fail('unsupported', 'the server does not offer AUTH PLAIN');
    await c.write('AUTH PLAIN ', { secret: 'password', encode: 'plain_b64', user: String(s.username || '') }, '\r\n');
    expect(await reply(c), [235], 'login');
    await command(c, 'MAIL FROM:<' + from + '>', [250], 'MAIL FROM');
    // One refused recipient stops the whole message, so nobody gets a partial send.
    for (const r of req.recipients) await command(c, 'RCPT TO:<' + r.identifier + '>', [250, 251], 'recipient ' + short(r.identifier, 80));
    await command(c, 'DATA', [354], 'DATA');
    await c.write(message);
    if (files.length) await writeFiles(c, files, boundary);
    // A failed marker write can still have reached the server; never assume a retry is safe.
    sent = true;
    await c.write('\r\n.\r\n');
    const done = await reply(c);
    if (done.code !== 250 && (done.code < 400 || done.code >= 600)) {
      fail('uncertain', 'unexpected final reply (' + done.code + '): ' + done.text);
    }
    expect(done, [250], 'the message was not accepted');
    try { await c.write('QUIT\r\n'); } catch (e) { /* the message is already accepted */ }
    return { provider_ref: short(done.text, 160) };
  } catch (e) {
    const msg = String(e && e.message || e);
    if (sent && !/^chan_(auth|rejected|rate_limited|server|unsupported|uncertain):/.test(msg)) {
      fail('uncertain', 'no clear answer after the message was sent: ' + short(msg, 120));
    }
    if (/^chan_/.test(msg)) throw e;
    fail('server', short(msg, 160));
  } finally {
    try { await c.close(); } catch (e) { /* already closed */ }
  }
}

export default { send };
