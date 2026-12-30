# OpenAI-compatible

An inference plugin for [Falco](https://github.com/rb81/falco): chat and
embeddings with any endpoint that speaks the OpenAI protocol — OpenAI,
OpenRouter, or a local model server such as Ollama. It installs from Falco's
official plugin store (Settings > Plugins); it also ships inside the Falco
binary as a bundled plugin.

## Settings

- `base_url` — the endpoint's base address.
- `api_key` — the endpoint's API key, stored encrypted and never shown again.
  Not needed for a local server.
- Presets fill in the address and key format for OpenRouter, OpenAI and
  Ollama (this computer).
- `max_tokens_field` — how the endpoint names its token limit.

## Known limits

- The configured endpoint sees the prompts and messages you send. With a
  local server, nothing leaves your computer.

## Tests

The behavior test lives in `tests/` and runs through the repository's
`tests/run.sh` with node: the plugin runs with a stub http helper, checking
the speech (TTS) model listing and the audio request routing.
