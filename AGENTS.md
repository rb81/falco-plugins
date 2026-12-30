# AGENTS.md

Rules for AI agents working in the Falco plugin registry.

- Generated files (`index.yaml`, `plugin.yaml`, `plugin.zip`, and everything
  under `versions/`) are produced by `go run ./cmd/mkregistry -root <this
  repo>`, run from the falco repository. Never edit them by hand: edit
  `plugins/<id>/src/` and bump `version:` in the front matter instead.
- Published versions under `versions/` are immutable; changing source under a
  published version fails the build.
- Before committing, run the check from the falco repository:
  `go run ./cmd/mkregistry -root <this repo> -check`.
- Every plugin must state `author` and `published` in its front matter; the
  review the Falco client shows names them.
- Plugin behavior tests live in `plugins/<id>/tests/` (Go files plus a
  `package` file naming the falco package they are copied into). They import
  `falco/internal` packages, which a separate module cannot import, so they
  only run through `tests/run.sh`, never in place. Run
  `FALCO_DIR=../falco ./tests/run.sh` before committing a plugin change; CI
  runs the same script against the pinned `FALCO_REF`.
- Plugins that Falco bundles (listed in falco's `internal/bundled/sources.txt`)
  are synced into Falco by `go run ./cmd/syncplugins -root <this repo>` from
  the falco repository: edit the source here, commit, then re-run the sync
  there. Falco's CI verifies its copies match this repository's pinned commit.
- Keep each plugin's `README.md` (public description, settings, known limits)
  and `AGENTS.md` accurate when the plugin changes.
- Keep the repository public-safe: no secrets, credentials or private notes.
  `.local/` is ignored and stays out of commits.
