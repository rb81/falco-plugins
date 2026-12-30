# Web scraper

A reading plugin for [Falco](https://github.com/rb81/falco): turn a fetched
web page into clean text or Markdown, stored in parts the agent can read and
search. It installs from Falco's official plugin store (Settings >
Plugins); it also ships inside the Falco binary as a bundled plugin. It has
no settings and no account.

## Known limits

- It processes pages the reading adapter fetched for you; it does not browse
  on its own.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the plugin runs in Falco's
real plugin runtime against a fake record store, checking HTML text
extraction, part storage and read-back, re-fetch replacement, and the
error mapping.
