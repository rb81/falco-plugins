/*
---
id: tts-elevenlabs
name: ElevenLabs (online)
version: 1.1.6
author: Rakan Brahedni
author_url: https://github.com/rb81
published: "2026-12-24"
licence: Apache-2.0
adapter: voice
purpose: Speak replies aloud with natural ElevenLabs voices that understand tone tags such as [laughs]. Only the short spoken text is sent to ElevenLabs; it needs your own ElevenLabs API key.
permissions:
  helpers: [http, log]
  destinations:
    - url: https://api.elevenlabs.io/
  secret_bindings:
    - setting: api_key
      destination:
        url: https://api.elevenlabs.io/
      header: xi-api-key
  raw_secrets: []
settings:
  - name: api_key
    label: ElevenLabs API key
    help: Stored encrypted. Create a restricted key with Text to Speech (access) and Voices (read), so your voices can be listed.
    type: secret
  - name: model
    label: Voice engine
    help: The ElevenLabs engine that makes the speech. v4 Turbo is the fastest; the others sound richer or cover more languages. Free ElevenLabs plans may only allow some engines; if one is refused, pick another.
    type: enum
    options: [eleven_v4_turbo, eleven_v4, eleven_v3, eleven_flash_v2_5, eleven_multilingual_v2]
  - name: consent
    label: I understand what is sent
    help: Set by the Voice settings page when you agree to send the spoken text to ElevenLabs.
    type: boolean
voice:
  kind: tts
  runtime: remote
  version: 1.0.0
  prepare: true
  account_voices: true
  sample_rate: 24000
  voices:
    - { id: rachel, label: Rachel (US - calm), gender: female, language: en-US }
    - { id: bella, label: Sarah (US - soft), gender: female, language: en-US }
    - { id: elli, label: Elli (US - young), gender: female, language: en-US }
    - { id: domi, label: Domi (US - strong), gender: female, language: en-US }
    - { id: adam, label: Adam (US - deep), gender: male, language: en-US }
    - { id: josh, label: Josh (US - warm), gender: male, language: en-US }
    - { id: antoni, label: Antoni (US - well rounded), gender: male, language: en-US }
    - { id: sam, label: Sam (US - raspy), gender: male, language: en-US }
  tags: ["[laughs]", "[chuckles]", "[sighs]", "[whispers]", "[excited]", "[curious]", "[sarcastic]"]
  disclosure:
    sends: The spoken text of each reply (one to three short sentences in voice mode, or the message you ask to be read aloud), after the usual private-data scrubbing, plus the chosen voice and model. It goes to api.elevenlabs.io over an encrypted connection with your API key.
    not_sent: Your full chat, your questions, tool results, files, your name, and your microphone audio. Speech recognition stays on this device. ElevenLabs sees the spoken text and may keep it under its own terms.
---
*/

// This plugin turns one short piece of text into speech with the ElevenLabs
// text-to-speech service. The core calls it with the "speak" operation and
// passes on each audio piece as it arrives, so sound can start before the
// whole sentence is made. The "prepare" operation splits a reply into
// sentences, exactly like the on-device plugins.
//
// The API key never reaches this code: the core adds the xi-api-key header
// itself and only to api.elevenlabs.io. Binary audio cannot pass through the
// plugin runtime, so the service's "with-timestamps" stream is used: it
// delivers the audio as base64 inside JSON objects.
//
// Stream events sent with ctx.emit: {type: "audio", pcm_b64: string}, 24 kHz
// 16-bit mono little-endian samples (the base64 of a piece may end in the
// middle of a sample; the core joins the pieces).

const HOST = "https://api.elevenlabs.io";
const RATE = 24000;
const MAX_TEXT = 800;
const PIECE = 32768; // base64 characters per event; a multiple of 4
const MAX_ERROR = 600;
const MODELS = ["eleven_v4_turbo", "eleven_v4", "eleven_v3", "eleven_flash_v2_5", "eleven_multilingual_v2"];

// The built-in voices. The ids are ElevenLabs' public premade voices.
const VOICES = {
  rachel: "21m00Tcm4TlvDq8ikWAM",
  bella: "EXAVITQu4vr4xnSDxMaL",
  elli: "MF3mGyEYCl7XYWbV9V6O",
  domi: "AZnzlk1XvdvUeBnXmlld",
  adam: "pNInz6obpgDQGcFmaJgB",
  josh: "TxGEqnHWrfWFTfGW9XjX",
  antoni: "ErXwobaYiN019PkySvjV",
  sam: "yoZ06aMxZJJ28mfd3POQ",
};

// PLAN_WORDS are the words ElevenLabs uses when a plan does not allow
// something (a model, or a library voice used through the API).
const PLAN_WORDS = /paid|plan|subscri|upgrade|free tier|free user|payment/i;

// fail builds the error object the adapter expects.
function fail(code, message, retryable) {
  return { error: { code: code, message: String(message).slice(0, MAX_ERROR), retryable: Boolean(retryable) } };
}

// httpError maps an HTTP status to a short, user-readable error.
function httpError(status, body) {
  let detail = "";
  try {
    const d = JSON.parse(body).detail;
    detail = typeof d === "string" ? d : d && d.message ? d.message : "";
  } catch (_) { /* not JSON */ }
  detail = String(detail).replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
  if (status === 402 || ((status === 400 || status === 403 || status === 422) && PLAN_WORDS.test(detail))) {
    return fail("plan_required", "Your ElevenLabs plan does not allow this model or voice. Pick another, or upgrade" + (detail ? ". ElevenLabs said: " + detail : ""), false);
  }
  if (status === 401 || status === 403) return fail("unauthorized", "ElevenLabs refused the API key (it needs the Text to Speech and Voices read permissions)" + (detail ? ": " + detail : ""), false);
  if (status === 404) return fail("not_found", "ElevenLabs does not know that voice id", false);
  if (status === 422) return fail("invalid_request", "ElevenLabs rejected the request" + (detail ? ": " + detail : ""), false);
  if (status === 429) return fail("rate_limited", "ElevenLabs says too many requests or your quota is used up" + (detail ? ": " + detail : ""), true);
  return fail("upstream", "ElevenLabs returned HTTP " + status + (detail ? ": " + detail : ""), status >= 500);
}

// takeObjects removes every complete top-level JSON object from the front of
// text and returns them with the unread rest. It copes with objects split
// across chunks, and with newline-separated or back-to-back objects.
function takeObjects(text) {
  const out = [];
  let depth = 0, inString = false, escaped = false, start = -1, used = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === "\"") inString = false;
    } else if (c === "\"") {
      inString = true;
    } else if (c === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (c === "}" && depth > 0) {
      depth--;
      if (depth === 0) { out.push(text.slice(start, i + 1)); used = i + 1; }
    }
  }
  return { objects: out, rest: depth === 0 ? "" : text.slice(used) };
}

// sendAudio passes base64 audio on in pieces small enough for one event.
function sendAudio(ctx, b64) {
  for (let i = 0; i < b64.length; i += PIECE) ctx.emit({ type: "audio", pcm_b64: b64.slice(i, i + PIECE) });
}

// speak makes the audio for one short text and emits it as it arrives.
async function speak(input, ctx) {
  const text = String(input.text || "").replace(/\s+/g, " ").trim();
  if (text === "") return fail("invalid_request", "there is no text to speak", false);
  if (text.length > MAX_TEXT) return fail("invalid_request", "the text is too long for one request", false);
  const settings = input.settings || {};
  if ((input.configured_secrets || []).indexOf("api_key") < 0) return fail("unauthorized", "add your ElevenLabs API key in Settings, Voice", false);
  if (settings.consent !== true) return fail("not_agreed", "agree to send the spoken text to ElevenLabs in Settings, Voice", false);
  const voice = VOICES[input.voice] || String(input.voice || "");
  if (!/^[A-Za-z0-9_-]{6,64}$/.test(voice)) return fail("invalid_request", "unknown voice", false);
  const model = MODELS.indexOf(settings.model) >= 0 ? settings.model : MODELS[0];
  const speed = Math.min(1.2, Math.max(0.7, Number(input.speed) || 1));
  const body = JSON.stringify({ text: text, model_id: model, voice_settings: { speed: speed } });
  const url = HOST + "/v1/text-to-speech/" + encodeURIComponent(voice) + "/stream/with-timestamps?output_format=pcm_" + RATE;
  let buffer = "", errorBody = "", sawAudio = false, bad = "";
  let res;
  try {
    res = await http.stream({ method: "POST", url: url, headers: { "Content-Type": "application/json", "Accept": "application/json", "xi-api-key": { secret: "api_key", prefix: "" } }, body: body }, function (chunk) {
      if (ctx.cancelled()) throw new Error("cancelled");
      if (errorBody.length > 0 || (!sawAudio && buffer === "" && chunk.trim() !== "" && chunk.trim()[0] !== "{")) {
        errorBody += chunk;
        return;
      }
      buffer += chunk;
      const parsed = takeObjects(buffer);
      buffer = parsed.rest;
      for (const raw of parsed.objects) {
        let obj;
        try { obj = JSON.parse(raw); } catch (_) { bad = "the audio stream was not valid JSON"; continue; }
        if (obj && typeof obj.audio_base64 === "string" && obj.audio_base64 !== "") {
          sawAudio = true;
          sendAudio(ctx, obj.audio_base64);
        } else if (obj && obj.detail && !sawAudio) {
          errorBody = raw;
        }
      }
      if (buffer.length > 4000000) throw new Error("response too large");
    });
  } catch (e) {
    const m = String(e && e.message ? e.message : e);
    if (m === "cancelled") return fail("cancelled", "cancelled", false);
    return fail("transport", "could not reach ElevenLabs: " + m, true);
  }
  if (res.status !== 200) return httpError(res.status, errorBody || buffer);
  if (!sawAudio) return errorBody ? httpError(200, errorBody) : fail("bad_response", bad || "ElevenLabs sent no audio", true);
  return { rate: RATE };
}

// plain strips what the ear cannot use. Square-bracket tags such as [laughs]
// are kept, because the service reads them as directions.
function plain(text) {
  return String(text)
    .replace(/```[\s\S]*?(```|$)/g, "\n")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\b(?:https?:\/\/|www\.)\S+/gi, "")
    .replace(/<[^>\n]{1,200}>/g, " ")
    .replace(/^\s*(?:[-+*>]|\d+[.)])\s+/gm, "")
    .replace(/[`*_~#|]+/g, " ")
    .split("\n").map((l) => l.replace(/\s+/g, " ").trim()).filter(Boolean).join("\n");
}

// sentences splits prose at sentence ends and line breaks.
function sentences(text) {
  const out = [];
  for (const line of text.split("\n")) {
    const parts = line.match(/[^.!?]+(?:[.!?]+(?=\s|$)|$)/g) || [];
    for (const p of parts) if (p.trim()) out.push(p.trim());
  }
  return out;
}

// cut splits one overlong sentence at spaces so no piece exceeds max.
function cut(s, max) {
  const out = [];
  while (s.length > max) {
    let i = s.lastIndexOf(" ", max);
    if (i <= 0) i = max;
    out.push(s.slice(0, i).trim());
    s = s.slice(i).trim();
  }
  if (s) out.push(s);
  return out;
}

// prepare returns {chunks}; the adapter checks the count and lengths again.
function prepare(req) {
  const max = Math.min(Math.max(Number(req.max_chunk_runes) || 220, 40), 400);
  const chunks = [];
  let cur = "";
  for (const s of sentences(plain(req.text || ""))) {
    for (const piece of cut(s, max)) {
      if (cur && (cur + " " + piece).length > max) { chunks.push(cur); cur = piece; }
      else cur = cur ? cur + " " + piece : piece;
    }
  }
  if (cur) chunks.push(cur);
  return { chunks };
}

// voices lists the voices of the user's ElevenLabs account (the premade ones
// and any the user added from the library), optionally filtered by a search
// word. Only the key and the search word are sent.
async function voices(input) {
  if ((input.configured_secrets || []).indexOf("api_key") < 0) return fail("unauthorized", "add your ElevenLabs API key in Settings, Voice", false);
  if ((input.settings || {}).consent !== true) return fail("not_agreed", "agree to use ElevenLabs in Settings, Voice", false);
  const search = String(input.search || "").replace(/[^\p{L}\p{N} _-]/gu, "").trim().slice(0, 60);
  const url = HOST + "/v2/voices?page_size=100&sort=name&sort_direction=asc&include_total_count=false" + (search ? "&search=" + encodeURIComponent(search) : "");
  let res;
  try {
    res = await http.request({ method: "GET", url: url, headers: { "Accept": "application/json", "xi-api-key": { secret: "api_key", prefix: "" } } });
  } catch (e) {
    return fail("transport", "could not reach ElevenLabs: " + String(e && e.message ? e.message : e), true);
  }
  if (res.status !== 200) return httpError(res.status, String(res.body || ""));
  let list;
  try { list = JSON.parse(res.body).voices; } catch (_) { return fail("bad_response", "ElevenLabs sent a list that could not be read", true); }
  if (!Array.isArray(list)) return fail("bad_response", "ElevenLabs sent a list that could not be read", true);
  const out = [];
  for (const v of list) {
    if (!v || typeof v.voice_id !== "string") continue;
    const labels = v.labels && typeof v.labels === "object" ? v.labels : {};
    const detail = [labels.accent, labels.age, labels.descriptive || labels.use_case].filter((x) => typeof x === "string" && x).join(", ");
    out.push({
      id: v.voice_id,
      label: String(v.name || v.voice_id).slice(0, 60) + (detail ? " (" + detail.slice(0, 40) + ")" : ""),
      gender: typeof labels.gender === "string" ? labels.gender : "",
      language: typeof labels.language === "string" ? labels.language : "",
    });
  }
  return { voices: out };
}

export default { prepare, speak, voices };
