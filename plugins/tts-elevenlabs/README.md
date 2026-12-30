# ElevenLabs (online)

A remote text-to-speech plugin for [Falco](https://github.com/rb81/falco):
it speaks replies aloud with natural ElevenLabs voices that understand tone
tags such as [laughs]. Only the short spoken text is sent to ElevenLabs,
together with the chosen voice and model; the audio streams back and plays
as it arrives. It installs from Falco's official plugin store
(Settings > Plugins); it does not ship inside the Falco binary.

## Settings

- `api_key` — your ElevenLabs API key, stored encrypted and never shown
  again. Create a restricted key with Text to Speech (access) and Voices
  (read), so your voices can be listed.
- `model` — the ElevenLabs engine that makes the speech. v4 Turbo is the
  fastest; the others sound richer or cover more languages.
- `consent` — set by the Voice settings page when you agree to send the
  spoken text to ElevenLabs. Withdrawing consent also clears the plugin
  from the voice preferences.

The Voice list on the settings page shows the voices in your ElevenLabs
account (the premade ones and any you added from their library); type a
word and press Enter to search them.

## Known limits

- Free ElevenLabs plans cannot use library voices or some models through
  the API: Falco reports this as `plan_required` so the page can say so
  plainly, and you can pick another model or voice.
- Using the plugin may cost money with the provider. ElevenLabs sees the
  spoken text and may keep it under its own terms; your full chat, files
  and microphone audio are never sent.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the plugin runs in Falco's
real plugin runtime against a fake transport, checking the request it
builds (host, path, key reference, body), streamed audio pieces (including
objects split across chunks), and how failures are reported.
