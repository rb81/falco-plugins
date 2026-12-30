# Falco plugin registry

The official plugin registry for [Falco](https://github.com/rb81/falco) — the
store a Falco app can optionally connect to for downloading and installing
plugins. Falco stays local-first: the store is off by default and the app
works fully without it.

## Layout

- `plugins/<id>/src/` — the plugin source: `plugin.js` with its YAML front
  matter, optionally `module.js` or per-engine `module-<engine>.js` files
  (browser voice plugins) and `.html` card templates. This is the only
  hand-edited code; the directory name must equal the front matter `id`.
- `plugins/<id>/README.md` — the public description of the plugin.
- `plugins/<id>/AGENTS.md` — rules for agents working on that plugin.
- `plugins/<id>/tests/` — the plugin's behavior tests (Go files plus a
  `package` file naming the falco package they are copied into).
- `plugins/<id>/versions/<version>/` — generated and immutable once
  published: `plugin.zip`, `plugin.yaml` and a `src/` snapshot for viewing.
- `plugins/<id>/plugin.zip` and `plugin.yaml` — generated mirrors of the
  latest version.
- `index.yaml` — the generated listing of every plugin and version, with
  hashes and download URLs relative to the registry base URL.
- `tests/run.sh` — runs every plugin's behavior tests (see below).
- `go.mod` — a module-boundary marker only: the registry's Go test files
  compile solely inside a falco checkout via `tests/run.sh`, and this file
  keeps Go commands run from falco (build, vet, test) from traversing the
  registry when CI checks it out inside the falco workspace.

## Adding or updating a plugin

1. Edit `plugins/<id>/src/` (or add a new plugin directory).
2. Bump `version:` (and `published:`) in the front matter of `plugin.js`.
3. From the [falco](https://github.com/rb81/falco) repository, run
   `go run ./cmd/mkregistry -root ../falco-plugins` to validate the plugin and
   rebuild the generated files.
4. Review the generated changes and commit. CI re-runs the check:
   `go run ./cmd/mkregistry -root . -check`.
5. If Falco bundles the plugin, re-run `go run ./cmd/syncplugins -root
   ../falco-plugins` from the falco repository and commit the refreshed copy
   there; falco's CI verifies the copy against this repository's pinned
   commit.

Published versions are immutable: never edit files under `versions/`; bump
the version instead. See `docs/plugin-registry.md` in the falco repository
for what the build guarantees.

## Running the plugin tests

```sh
FALCO_DIR=../falco ./tests/run.sh
```

The behavior tests import `falco/internal` packages, which a separate module
cannot import (Go's `internal/` rule), so the script archives the falco
repository at HEAD of `FALCO_DIR` into a temporary directory — commit falco
first; uncommitted changes are not tested — copies each plugin's `src/`
directory and `tests/*.go` into it (the target package is named in
`tests/package`) and runs `go test` there. The falco working tree is never
touched. CI checks falco out at the pinned `FALCO_REF` and runs the same
script, so local and CI runs test the same code.
