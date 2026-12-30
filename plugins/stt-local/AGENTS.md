# AGENTS.md — stt-local

Rules for agents working on this plugin. The repository root `AGENTS.md`
applies too.

- The source is `src/plugin.js` plus the per-engine browser modules
  `src/module-<engine>.js` (one per engine id declared in the front matter;
  their SHA-256 and size are pinned in each engine's `module:` entry; two
  engines may pin the same module file). `src/` may only contain
  `plugin.js`, `module.js`, `module-<engine>.js` and `.html` card templates.
  Bump `version:` (and `published:`) in the front matter on every change,
  then regenerate the published files with
  `go run ./cmd/mkregistry -root <registry>` from the falco repository.
- The same sources ship inside the falco repository as bundled plugins
  (`internal/bundled/`); keep the two copies identical.
- Behavior tests live in `tests/` and run only through the repository's
  `tests/run.sh` (they import `falco/internal` packages). Run
  `FALCO_DIR=../falco ./tests/run.sh` from the repository root before
  committing.
- Keep `README.md` (engines, settings, known limits) accurate when the
  plugin changes; it is the public documentation users see.
