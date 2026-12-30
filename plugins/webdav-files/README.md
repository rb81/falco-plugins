# WebDAV files

A files plugin for [Falco](https://github.com/rb81/falco): fixed file
operations in one host-approved HTTPS WebDAV collection. It installs from
Falco's official plugin store (Settings > Plugins); it also ships inside the
Falco binary as a bundled plugin.

## Settings

- `root_url` — the server address; add a folder after it to use only that
  folder.
- `username` — your account name.
- `password` — your password, stored encrypted and never shown again.

## Known limits

- Operations stay inside the approved collection root; the plugin cannot
  reach other folders or servers.
