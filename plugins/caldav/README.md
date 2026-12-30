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
