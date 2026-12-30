# AGENTS.md — tts-elevenlabs

Rules for agents working on this plugin. The repository root `AGENTS.md`
applies too.

- The source is `src/plugin.js`; `src/` may only contain `plugin.js`,
  `module.js` and `.html` card templates. Bump `version:` (and `published:`)
  in the front matter on every change, then regenerate the published files
  with `go run ./cmd/mkregistry -root <registry>` from the falco repository.
- Behavior tests live in `tests/` and run only through the repository's
  `tests/run.sh` (they import `falco/internal` packages). Run
  `FALCO_DIR=../falco ./tests/run.sh` from the repository root before
  committing.
- Keep `README.md` (settings, known limits) accurate when the plugin
  changes; it is the public documentation users see.
