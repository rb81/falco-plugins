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
- Keep the repository public-safe: no secrets, credentials or private notes.
  `.local/` is ignored and stays out of commits.
