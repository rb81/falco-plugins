# Email (IMAP)

A channel plugin for [Falco](https://github.com/rb81/falco): receive email
from any IMAP server with a user name and password, over a TLS connection
only. Receive only — it never sends, marks as read or deletes mail. It
installs from Falco's official plugin store (Settings > Plugins); it also
ships inside the Falco binary as a bundled plugin.

## Settings

- `host` and `port` — the IMAP server address.
- `security` — the connection security (TLS only).
- `username` — your account name.
- `password` — your password or app password, stored encrypted and never
  shown again.

## Known limits

- The server sees your mail and credentials. Use an app password where the
  provider offers one.
