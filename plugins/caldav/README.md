# CalDAV calendar

A calendar plugin for [Falco](https://github.com/rb81/falco): read and
manage events in any CalDAV calendar account with a user name and password.
It installs from Falco's official plugin store (Settings > Plugins); it also
ships inside the Falco binary as a bundled plugin.

## Settings

- `url` — the CalDAV server address.
- `username` — your account name.
- `password` — your password or an app password, stored encrypted and never
  shown again.

## Known limits

- The server sees your calendar data and credentials. Use an app password
  where the provider offers one.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the plugin runs in Falco's
real plugin runtime against a fake CalDAV server, checking event reading,
time-range listing with the agenda card, and the error mapping.
