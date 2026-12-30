# SFTP files

A files plugin for [Falco](https://github.com/rb81/falco): fixed file
operations in one host-approved SFTP account root. It installs from Falco's
official plugin store (Settings > Plugins); it also ships inside the Falco
binary as a bundled plugin.

## Settings

- `host` and `port` — the server address.
- `root` — the starting folder; operations stay inside it.
- `username` — your account name, with its password or key stored encrypted
  and never shown again.

## Known limits

- The server's host key is shown for your review on first connect.
- Operations stay inside the approved account root.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: every operation is checked
to delegate to the host-bound file capability, to fail without one, and to
fail when the capability fails.
