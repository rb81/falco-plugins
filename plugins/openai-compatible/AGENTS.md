# AGENTS.md — openai-compatible

Rules for agents working on this plugin. The repository root `AGENTS.md`
applies too.

- The source is `src/plugin.js` (plus any card templates or module files in
  `src/`). Bump `version:` (and `published:`) in the front matter on every
  change, then regenerate the published files with
  `go run ./cmd/mkregistry -root <registry>` from the falco repository.
- This plugin is also bundled inside Falco: after committing here, run
  `go run ./cmd/syncplugins -root <registry>` from the falco repository to
  refresh Falco's copy (see docs/plugin-registry.md there).
- Behavior tests live in `tests/` and run only through the repository's
  `tests/run.sh` (they import `falco/internal` packages). Run
  `FALCO_DIR=../falco ./tests/run.sh` from the repository root before
  committing.
- Keep `README.md` (settings, known limits) accurate when the plugin
  changes; it is the public documentation users see.
