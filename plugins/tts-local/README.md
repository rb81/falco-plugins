# TTS (Local)

A text-to-speech plugin for [Falco](https://github.com/rb81/falco): it
speaks replies aloud with an open model that runs entirely on your device
after a one-time download. Text never leaves your browser. It installs from
Falco's official plugin store (Settings > Plugins); it also ships inside the
Falco binary as a bundled plugin.

## Engines

The plugin bundles two engines; pick one in Settings > Voice (or in the
plugin's settings):

- **Kokoro** — natural speech in several US and UK voices; about 119 MB to
  download.
- **Heart** — speaks within milliseconds; about 10 MB to download.

Both run in the browser tab (WebAssembly); the first speech may take a
moment while the model loads.

## Settings

- `engine` — the speech model this instance runs (kokoro or heart). You can
  also change it in Settings > Voice.

## Known limits

- The first use downloads the model files (see the sizes above); later uses
  load them from the local cache.
- Speech runs in a browser tab, so it needs that tab to stay open while
  speaking.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the plugin's `prepare`
operation runs in Falco's real plugin runtime, checking that markup is
stripped, sentences are packed into size-limited chunks, overlong sentences
are cut at spaces, and the chunk-size limits are clamped.
