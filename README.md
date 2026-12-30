# Falco plugin registry

The official plugin registry for [Falco](https://github.com/rb81/falco) — the
store a Falco app can optionally connect to for downloading and installing
plugins. Falco stays local-first: the store is off by default and the app
works fully without it.

## Layout

- `plugins/<id>/src/` — the plugin source: `plugin.js` with its YAML front
  matter, optionally `module.js` (browser voice plugins) and `.html` card
  templates. This is the only hand-edited code; the directory name must equal
  the front matter `id`.
- `plugins/<id>/README.md` — the public description of the plugin.
- `plugins/<id>/versions/<version>/` — generated and immutable once
  published: `plugin.zip`, `plugin.yaml` and a `src/` snapshot for viewing.
- `plugins/<id>/plugin.zip` and `plugin.yaml` — generated mirrors of the
  latest version.
- `index.yaml` — the generated listing of every plugin and version, with
  hashes and download URLs relative to the registry base URL.

## Adding or updating a plugin

1. Edit `plugins/<id>/src/` (or add a new plugin directory).
2. Bump `version:` (and `published:`) in the front matter of `plugin.js`.
3. From the [falco](https://github.com/rb81/falco) repository, run
   `go run ./cmd/mkregistry -root ../falco-plugins` to validate the plugin and
   rebuild the generated files.
4. Review the generated changes and commit. CI re-runs the check:
   `go run ./cmd/mkregistry -root . -check`.

Published versions are immutable: never edit files under `versions/`; bump
the version instead. See `docs/plugin-registry.md` in the falco repository
for what the build guarantees.
