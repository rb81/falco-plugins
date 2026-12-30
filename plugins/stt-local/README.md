# STT (Local)

A speech-to-text plugin for [Falco](https://github.com/rb81/falco): it turns
your speech into text with an open model that runs entirely on your device
after a one-time download. Audio never leaves your browser. It installs from
Falco's official plugin store (Settings > Plugins); it also ships inside the
Falco binary as a bundled plugin.

## Engines

The plugin bundles two engines; pick one in Settings > Voice (or in the
plugin's settings):

- **Moonshine** — the default; no padding, fast on short clips; about 55 MB
  to download.
- **Whisper** — pads every clip to 30 seconds; about 66 MB to download.

Both run in the browser tab (WebAssembly); the first transcription may take
a moment while the model loads.

## Settings

- `engine` — the recognition model this instance runs (moonshine or
  whisper). You can also change it in Settings > Voice.

## Known limits

- The first use downloads the model files (see the sizes above); later uses
  load them from the local cache.
- Transcription runs in a browser tab, so it needs that tab to stay open
  while recording.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: they parse the plugin's
declaration and check the engine order, the engine setting, and that each
engine's module pin matches the SHA-256 and size of the module file that
ships in `src/`.
