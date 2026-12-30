# Zoho Calendar

A calendar plugin for [Falco](https://github.com/rb81/falco): it talks Zoho
Calendar's own REST API through Falco's OAuth broker, so events are created
as the account and Zoho sends the invitations itself — the generic CalDAV
plugin cannot do that. It installs from Falco's official plugin store
(Settings > Plugins); it does not ship inside the Falco binary.

## Settings

`client_id`, `client_secret` (from a Zoho API Console server-based
application with the scopes the plugin declares), `accounts_url` and
`api_base` (regional data-centre hosts), an optional `calendar_id` to
restrict the account to one calendar, and an optional `account_email` (your
Zoho address, used only to recognize your own events). The account connects
through the OAuth broker: press Connect on the account card and sign in at
Zoho; the browser returns to Falco by itself (register the redirect URL the
card shows with Zoho when creating the client). The plugin maps the
adapter's operations onto Zoho's REST API
(`GET/POST/PUT/DELETE /api/v1/calendars/...`); ids are adapter-safe paths
that encode the Zoho calendar and event UIDs. Its `scheduling` operation
reports `sends: true` with the `account_email` address when set, so the
adapter's invitation gate runs and Zoho sends the invitations itself.

## Known limits

- Recurrence rules and event status are not mapped: recurrence and status
  writes are refused, and listed events do not show their rule.
- Attendee names are not written (Zoho takes addresses only); replies are read.
- All times are normalized to UTC. Write times always carry an offset or are
  date-only: the adapter resolves the `timezone` parameter into the offset
  before the call (10:00 with `Asia/Dubai` is written as 06:00Z), and a bare
  local time is refused rather than read as UTC.
- The organizer is read from the event JSON (Zoho names it per event). No
  Accounts profile call is made anywhere: that endpoint needs the extra
  `aaaserver.profile.READ` scope, and the calendar scopes alone are enough
  because Zoho's API enforces organizer-only attendee changes itself. When
  `account_email` is empty the adapter trusts the server as the authority on
  ownership; when it is set, the adapter can also refuse attendee changes on
  events organized by someone else before calling Zoho. The Connect consent
  URL carries `prompt=consent`, which forces Zoho to show the consent screen
  again instead of silently reusing an older grant.
- Tested against a fake Zoho server, not the live API.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the whole path — consent,
token exchange, Bearer injection, and the calendar operations including
invitations that Zoho sends itself — against fake Zoho REST and Accounts
servers over loopback.
