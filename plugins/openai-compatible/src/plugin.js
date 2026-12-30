/*
---
id: openai-compatible
name: OpenAI-compatible
version: 1.9.2
author: Rakan Brahedni
author_url: https://github.com/rb81
published: "2026-12-16"
licence: Apache-2.0
adapter: inference
purpose: Chat and create embeddings with any endpoint that speaks the OpenAI protocol, such as OpenAI, OpenRouter or a local model server.
permissions:
  helpers: [http, log]
  destinations:
    - from_setting: base_url
    - url: https://openrouter.ai/api/v1/models
  secret_bindings:
    - setting: api_key
      destination:
        from_setting: base_url
      header: Authorization
settings:
  - name: base_url
    label: Base URL
    help: Address of the API, including the version path, for example https://openrouter.ai/api/v1. Plain http:// and local or private addresses need your explicit approval.
    type: url
    required: true
  - name: api_key
    label: API key
    help: Optional. Sent only to the Base URL as a Bearer token. Leave empty for servers without authentication.
    type: secret
capabilities: [tools, streaming, vision, image_output, audio_output, embeddings]
reference_models: true
presets:
  - id: openrouter
    label: OpenRouter
    detail: Many models, one key
    name: OpenRouter
    settings: { base_url: "https://openrouter.ai/api/v1" }
  - id: openai
    label: OpenAI
    detail: api.openai.com
    name: OpenAI
    settings: { base_url: "https://api.openai.com/v1" }
  - id: ollama
    label: Ollama (this computer)
    detail: localhost, no key
    name: Ollama
    settings: { base_url: "http://localhost:11434/v1" }
supports: [temperature, top_p, stop, reasoning, options, strict_tools, response_format]
options:
  - name: max_tokens_field
    label: Output limit field
    help: Name of the request field that limits output tokens. Newer OpenAI reasoning models need max_completion_tokens.
    type: enum
    options: [max_tokens, max_completion_tokens]
  - name: seed
    label: Seed
    help: Ask the provider for repeatable sampling.
    type: integer
  - name: top_k
    label: Top K
    help: Provider-specific sampling limit (not every provider accepts it).
    type: integer
    min: 1
  - name: frequency_penalty
    label: Frequency penalty
    type: number
    min: -2
    max: 2
  - name: presence_penalty
    label: Presence penalty
    type: number
    min: -2
    max: 2
  - name: audio_voice
    label: Audio voice
    help: Voice name sent with audio output requests (for example alloy). Only used when a preset produces audio.
    type: string
  - name: stream_usage
    label: Request usage while streaming
    help: Sends stream_options.include_usage. Turn off if the server rejects it.
    type: boolean
---
*/

// OpenAI-compatible inference plugin.
//
// Operations (called by Falco's inference adapter):
//   chat        - one Chat Completions turn, streamed or not. A request that
//                 asks for audio output of a speech (TTS) model is routed to
//                 POST {base_url}/audio/speech instead, because the chat
//                 endpoint refuses such models with a 400. Only the user
//                 message text is spoken, with the media call's text labels
//                 ("Goal:", "Instructions:", …) stripped so the model does not
//                 read them aloud. The binary reply may be bare PCM
//                 (OpenRouter's default), which is returned with format
//                 "pcm16" so the core can wrap it into a WAV.
//   list_models - GET {base_url}/models (OpenRouter: merged with its speech list).
//   embed       - POST {base_url}/embeddings for a few texts; returns one vector per text.
//   embedding_models - the models that look like embedding models (see below).
//   reference_models - the model facts Falco shows (size, price, features):
//                      the provider's own list first, then OpenRouter's public
//                      list as the fallback and to fill in what the provider
//                      leaves out.
//
// Input: the adapter's neutral request plus `settings` (non-secret settings)
// and `configured_secrets` (names only). The API key is never visible here:
// it is attached by the core when the request is sent.
//
// Output: the adapter's neutral response, or {error: {code, message, retryable}}.
// Media: when the request lists "image" or "audio" in output_modalities, the
// plugin sends the Chat Completions "modalities" field and returns what the
// provider produced in message.media as base64 (images: message.images data
// URLs; audio: streamed 24 kHz PCM16 chunks). A link to media is never
// fetched: it is reported as an error. The reply of such a call is larger than
// 1 MB, so it is always read with http.stream, and the core grants the larger
// limits only to media calls. Speech (TTS) models are different: they only
// answer POST /audio/speech, which returns binary audio, so that reply is read
// with http.stream's b64 flag and returned as one base64 audio item.
//
// Stream events sent with ctx.emit: {type: "text"|"reasoning", delta: string}.

const MAX_BODY_CHARS = 1000000; // the core refuses larger HTTP bodies
const MAX_ACCUMULATED_CHARS = 1000000; // streamed text + reasoning + tool arguments
const MAX_RAW_CHARS = 1000000; // plain JSON body returned to a streaming request
const MEDIA_MAX_CHARS = 12000000; // base64 text of media in one reply (an 8 MiB file is about 11.2 million)
const AUDIO_RATE = 24000; // sample rate of PCM16 audio output
const REQUEST_FIELDS = ["settings", "configured_secrets", "model", "messages", "tools", "max_output_tokens",
  "stream", "temperature", "top_p", "stop", "reasoning", "options", "response_format", "output_modalities"];
const OPTION_FIELDS = ["max_tokens_field", "seed", "top_k", "frequency_penalty", "presence_penalty", "stream_usage", "audio_voice"];
const FINISH_REASONS = { stop: "stop", length: "length", tool_calls: "tool_calls", function_call: "tool_calls", content_filter: "content_filter" };

// Builds the error object the adapter expects in place of a response.
function fail(code, message, retryable) {
  return { error: { code: code, message: String(message).slice(0, 600), retryable: Boolean(retryable) } };
}

// Joins the base URL and a path without doubling slashes.
function endpoint(settings, path) {
  return String(settings.base_url).replace(/\/+$/, "") + path;
}

// Builds request headers. The Authorization value is a secret reference that
// the core resolves; this code never holds the key.
function buildHeaders(input, accept) {
  const headers = { "Content-Type": "application/json", "Accept": accept };
  if ((input.configured_secrets || []).indexOf("api_key") >= 0) {
    headers.Authorization = { secret: "api_key", prefix: "Bearer " };
  }
  return headers;
}

// Strips control characters and cuts text to max characters.
function cleanDetail(value, max) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return String(text === undefined ? "" : text).replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, max);
}

// Builds the "provider detail" text from an error object: its code, the
// provider name and the upstream reason that gateways put in metadata.raw
// (a string or an object). The whole detail stays under 480 characters.
function errorDetail(e) {
  if (!e || typeof e !== "object") return "";
  const parts = [];
  if (typeof e.code === "string" || typeof e.code === "number") parts.push("code " + cleanDetail(String(e.code), 40));
  const meta = e.metadata && typeof e.metadata === "object" ? e.metadata : null;
  if (meta && typeof meta.provider_name === "string") parts.push("provider " + cleanDetail(meta.provider_name, 60));
  if (meta && meta.raw !== undefined && meta.raw !== null) parts.push("reason " + cleanDetail(meta.raw, 360));
  return parts.join("; ").slice(0, 480);
}

// Maps an HTTP failure (status and raw body) to an adapter error.
function httpError(status, bodyText) {
  let message = "";
  let providerCode = "";
  let detail = "";
  try {
    const parsed = JSON.parse(bodyText);
    const e = parsed && parsed.error !== undefined ? parsed.error : parsed;
    if (typeof e === "string") message = e;
    else if (e && typeof e.message === "string") message = e.message;
    if (e && (typeof e.code === "string" || typeof e.code === "number")) providerCode = String(e.code);
    detail = errorDetail(e);
  } catch (_) {
    message = String(bodyText).slice(0, 300);
  }
  let code = "invalid_request";
  let retryable = false;
  if (status === 401 || status === 403) code = "auth";
  else if (status === 402) code = "payment_required";
  else if (status === 404) code = "not_found";
  else if (status === 408) { code = "timeout"; retryable = true; }
  else if (status === 429) { code = "rate_limit"; retryable = true; }
  else if (status >= 500) { code = "server_error"; retryable = true; }
  else if (status === 413 || providerCode === "context_length_exceeded" || /context length|maximum context/i.test(message)) code = "context_length";
  return fail(code, "HTTP " + status + (message ? ": " + cleanDetail(message, 120) : "") + (detail ? " (provider detail: " + detail + ")" : ""), retryable);
}

// Maps an error thrown by a helper (network, denied destination, limits).
function transportError(e) {
  const message = e && e.message ? String(e.message) : String(e);
  const retryable = /timeout|timed out|reset|refused|EOF|temporar|unreachable/i.test(message) && !/denied/i.test(message);
  return fail("transport", message, retryable);
}

// Rejects unknown top-level fields and checks optional fields. Returns an
// error object, or null when the request is acceptable.
function checkRequest(input) {
  for (const key of Object.keys(input)) {
    if (REQUEST_FIELDS.indexOf(key) < 0) return fail("unsupported_field", "unknown request field " + key, false);
  }
  if (input.temperature !== undefined && !(typeof input.temperature === "number" && input.temperature >= 0 && input.temperature <= 2)) {
    return fail("invalid_field", "temperature must be a number from 0 to 2", false);
  }
  if (input.top_p !== undefined && !(typeof input.top_p === "number" && input.top_p >= 0 && input.top_p <= 1)) {
    return fail("invalid_field", "top_p must be a number from 0 to 1", false);
  }
  if (input.stop !== undefined) {
    const ok = Array.isArray(input.stop) && input.stop.length >= 1 && input.stop.length <= 4 &&
      input.stop.every(function (s) { return typeof s === "string" && s.length > 0; });
    if (!ok) return fail("invalid_field", "stop must be 1 to 4 non-empty strings", false);
  }
  if (input.reasoning !== undefined) {
    const r = input.reasoning;
    const keys = r && typeof r === "object" ? Object.keys(r) : [];
    if (keys.length !== 1 || keys[0] !== "effort" || ["low", "medium", "high"].indexOf(r.effort) < 0) {
      return fail("invalid_field", "reasoning must be {effort: low|medium|high}", false);
    }
  }
  if (input.response_format !== undefined) {
    const f = input.response_format;
    if (!f || typeof f !== "object" || typeof f.name !== "string" || !f.schema || typeof f.schema !== "object") {
      return fail("invalid_field", "response_format must be {name, schema, strict?}", false);
    }
  }
  if (input.output_modalities !== undefined) {
    const m = input.output_modalities;
    if (!Array.isArray(m) || m.length < 1 || m.some(function (x) { return ["text", "image", "audio"].indexOf(x) < 0; })) {
      return fail("invalid_field", "output_modalities must list text, image or audio", false);
    }
  }
  if (input.options !== undefined) {
    const o = input.options;
    if (!o || typeof o !== "object" || Array.isArray(o)) return fail("invalid_field", "options must be an object", false);
    for (const key of Object.keys(o)) {
      if (OPTION_FIELDS.indexOf(key) < 0) return fail("unsupported_option", "unknown option " + key, false);
    }
  }
  return null;
}

// Builds the Chat Completions request body from the neutral request.
function buildBody(input) {
  const options = input.options || {};
  const body = { model: input.model, messages: [] };
  for (const m of input.messages) {
    const out = { role: m.role, content: m.content };
    if (m.images && m.images.length > 0) {
      // Pictures go as data URLs next to the text, in the standard content-parts form.
      out.content = [{ type: "text", text: m.content }].concat(m.images.map(function (img) {
        return { type: "image_url", image_url: { url: "data:" + img.mime + ";base64," + img.data } };
      }));
    }
    if (m.name) out.name = m.name;
    if (m.tool_call_id) out.tool_call_id = m.tool_call_id;
    if (m.tool_calls && m.tool_calls.length > 0) {
      out.tool_calls = m.tool_calls.map(function (c) {
        return { id: c.id, type: "function", function: { name: c.name, arguments: c.arguments } };
      });
      if (m.content === "") out.content = null;
    }
    body.messages.push(out);
  }
  if (input.tools && input.tools.length > 0) {
    body.tools = input.tools.map(function (t) {
      const fn = { name: t.name, description: t.description, parameters: t.input_schema };
      if (t.strict === true) fn.strict = true;
      return { type: "function", function: fn };
    });
    body.tool_choice = "auto";
    body.parallel_tool_calls = false;
  }
  body[options.max_tokens_field || "max_tokens"] = input.max_output_tokens;
  if (input.temperature !== undefined) body.temperature = input.temperature;
  if (input.top_p !== undefined) body.top_p = input.top_p;
  if (input.stop !== undefined) body.stop = input.stop;
  if (input.response_format !== undefined) {
    body.response_format = { type: "json_schema",
      json_schema: { name: input.response_format.name, strict: input.response_format.strict === true, schema: input.response_format.schema } };
  }
  if (input.reasoning !== undefined) body.reasoning_effort = input.reasoning.effort;
  for (const key of ["seed", "top_k", "frequency_penalty", "presence_penalty"]) {
    if (options[key] !== undefined) body[key] = options[key];
  }
  if (wants(input, "image") || wants(input, "audio")) body.modalities = input.output_modalities;
  // Audio is always requested as a PCM16 stream: it is the one format both
  // OpenAI and OpenRouter accept for streamed audio, and OpenRouter requires streaming.
  if (wants(input, "audio")) {
    body.audio = { voice: options.audio_voice || "alloy", format: "pcm16" };
    body.stream = true;
  }
  if (input.stream) {
    body.stream = true;
    if (options.stream_usage !== false) body.stream_options = { include_usage: true };
  }
  return body;
}

// True when the request lists the output modality (image or audio).
function wants(input, modality) {
  return Array.isArray(input.output_modalities) && input.output_modalities.indexOf(modality) >= 0;
}

// True when the provider's own speech list contains the model. OpenRouter
// serves its TTS models only through /audio/speech; chat/completions answers
// them with a 400. Other providers keep the chat endpoint for audio output.
// A failed list lookup counts as "no", so the chat endpoint's own error is
// the one the user sees.
async function isSpeechModel(input) {
  if (!isOpenRouter(input.settings)) return false;
  const res = await fetchModels(endpoint(input.settings, "/models" + SPEECH_FILTER), buildHeaders(input, "application/json"));
  return !res.error && res.models.some(function (m) { return m.id === input.model; });
}

// The text to speak: the user messages joined in order. Media calls label
// those messages in their text ("Goal:\n…", "Instructions:\n…", …), so the
// labels are stripped here — otherwise the speech model reads "Goal" aloud.
const SPEECH_LABEL = /^(Goal|Instructions|Current context|Skill|Skill preferences):\n?/i;
function spokenText(input) {
  const parts = [];
  for (const m of input.messages || []) {
    if (m.role !== "user" || typeof m.content !== "string") continue;
    const c = m.content.replace(SPEECH_LABEL, "").trim();
    if (c !== "") parts.push(c);
  }
  return parts.join("\n\n");
}

// Decodes base64 text to a byte string (one char per byte). Used only for short
// error bodies, which are JSON, so non-ASCII bytes are not a concern here.
function decodeB64Text(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  let acc = 0, bits = 0;
  for (const ch of String(s)) {
    const v = A.indexOf(ch);
    if (v < 0) continue;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) { bits -= 8; out += String.fromCharCode((acc >> bits) & 0xff); }
  }
  return out;
}

// Speaks the request's text through the audio endpoint (POST {base_url}/audio/
// speech) and returns the sound as one audio media item. The reply is binary
// audio, so it is read with http.stream's b64 flag: the chunks arrive as base64
// pieces that concatenate into one valid base64 string. The Content-Type
// decides the shape: a container format (mp3, wav, ...) goes as one base64
// blob for the core to sniff, while bare PCM (OpenRouter's default
// audio/pcm;rate=...) goes with format "pcm16" and the sample rate, which the
// core wraps into a WAV header, because raw PCM has no magic bytes to sniff.
async function speech(input, ctx) {
  const text = spokenText(input);
  if (text === "") return fail("invalid_request", "an audio request needs text to speak", false);
  const options = input.options || {};
  const body = { model: input.model, input: text };
  if (options.audio_voice) body.voice = String(options.audio_voice);
  const url = endpoint(input.settings, "/audio/speech");
  let b64 = "";
  let res;
  try {
    res = await http.stream({ method: "POST", url: url, headers: buildHeaders(input, "*/*"), body: JSON.stringify(body), b64: true }, function (chunk) {
      if (ctx.cancelled()) throw new Error("cancelled");
      b64 += chunk;
      if (b64.length > MEDIA_MAX_CHARS) throw new Error("audio reply too large");
    });
  } catch (e) {
    return transportError(e);
  }
  const headers = res.headers || {};
  if (res.status !== 200) {
    // The error body came back base64 as well; decode it for the message.
    return httpError(res.status, decodeB64Text(b64) || "no error body");
  }
  if (b64 === "") return fail("bad_response", "the provider returned no audio", false);
  const encoding = String(headers["content-encoding"] || "").toLowerCase();
  if (encoding !== "" && encoding !== "identity") {
    return fail("bad_response", "the audio reply is compressed (Content-Encoding: " + encoding + "), which cannot be read; the core never sends Accept-Encoding, so ask the provider for an uncompressed response", false);
  }
  const ctype = String(headers["content-type"] || "");
  let item;
  if (ctype.indexOf("audio/pcm") === 0) {
    // Bare PCM: hand the core the raw samples with the rate from the header
    // (OpenRouter's default is 24 kHz mono 16-bit) so it can wrap a WAV.
    let rate = 24000;
    const m = /rate=(\d+)/i.exec(ctype);
    if (m) rate = Math.max(8000, Math.min(192000, parseInt(m[1], 10) || 0));
    item = { kind: "audio", format: "pcm16", sample_rate: rate, chunks: [b64], description: text.slice(0, 200) };
  } else {
    item = { kind: "audio", data: b64, description: text.slice(0, 200) };
  }
  return {
    message: { content: "", tool_calls: [], media: [item] },
    finish_reason: "stop",
    usage: { input_tokens: 0, output_tokens: 0 },
  };
}

// Takes the base64 payload out of an image entry. Only data URLs are used: a
// link is never fetched, so it becomes an error the user can read.
function imageData(entry) {
  const url = entry && entry.image_url && typeof entry.image_url.url === "string" ? entry.image_url.url :
    (entry && entry.image_url && typeof entry.image_url === "string" ? entry.image_url : "");
  const at = url.indexOf(";base64,");
  if (url.indexOf("data:") === 0 && at > 0) return { data: url.slice(at + 8) };
  return { error: fail("unsupported_media", "the provider returned a link to the image instead of the image itself; links are not fetched", false) };
}

// Builds the neutral media list from collected images and audio chunks.
function mediaList(images, audioChunks, transcript) {
  const media = images.map(function (data) { return { kind: "image", data: data }; });
  if (audioChunks.length > 0) {
    media.push({ kind: "audio", format: "pcm16", sample_rate: AUDIO_RATE, chunks: audioChunks, description: transcript });
  }
  return media;
}

// Reads token usage; providers that omit it report zero.
function readUsage(u) {
  const n = function (v) { return typeof v === "number" && v >= 0 && isFinite(v) ? Math.floor(v) : 0; };
  return { input_tokens: n(u && u.prompt_tokens), output_tokens: n(u && u.completion_tokens) };
}

// Normalizes a tool-call arguments value into a JSON string.
function argumentsText(value) {
  if (typeof value === "string") return value === "" ? "{}" : value;
  if (value && typeof value === "object") return JSON.stringify(value);
  return "{}";
}

// Converts one non-streaming completion to the neutral response.
function fromCompletion(c, input) {
  const choice = c && Array.isArray(c.choices) ? c.choices[0] : null;
  if (!choice || !choice.message) return fail("bad_response", "response has no choice", false);
  const message = choice.message;
  let content = "";
  if (typeof message.content === "string") content = message.content;
  else if (Array.isArray(message.content)) {
    content = message.content.map(function (p) { return p && typeof p.text === "string" ? p.text : ""; }).join("");
  }
  const out = { content: content, tool_calls: [] };
  for (const call of message.tool_calls || []) {
    if (!call || !call.function) return fail("bad_response", "malformed tool call", false);
    out.tool_calls.push({ id: typeof call.id === "string" ? call.id : "", name: String(call.function.name || ""), arguments: argumentsText(call.function.arguments) });
  }
  const reasoning = typeof message.reasoning_content === "string" ? message.reasoning_content :
    (typeof message.reasoning === "string" ? message.reasoning : "");
  if (reasoning !== "") out.reasoning = reasoning;
  const images = [];
  if (wants(input, "image")) {
    for (const entry of message.images || []) {
      const r = imageData(entry);
      if (r.error) return r.error;
      images.push(r.data);
    }
  }
  const audio = wants(input, "audio") && message.audio && typeof message.audio.data === "string" && message.audio.data !== "" ? [message.audio.data] : [];
  const transcript = message.audio && typeof message.audio.transcript === "string" ? message.audio.transcript : "";
  const media = mediaList(images, audio, transcript);
  if (media.length > 0) out.media = media;
  let finish = FINISH_REASONS[choice.finish_reason] || "other";
  if (!choice.finish_reason) finish = out.tool_calls.length > 0 ? "tool_calls" : "stop";
  return { message: out, finish_reason: finish, usage: readUsage(c.usage) };
}

// Runs a non-streaming chat request.
async function chatOnce(input, url, body) {
  let res;
  try {
    res = await http.request({ method: "POST", url: url, headers: buildHeaders(input, "application/json"), body: body });
  } catch (e) {
    return transportError(e);
  }
  if (res.status !== 200) return httpError(res.status, res.body);
  let parsed;
  try { parsed = JSON.parse(res.body); } catch (_) { return fail("bad_response", "response is not JSON", false); }
  if (parsed && parsed.error) return httpError(200, res.body);
  return fromCompletion(parsed, input);
}

// Runs a streaming chat request: parses server-sent events, emits text and
// reasoning deltas, and assembles tool-call fragments into whole calls.
async function chatStream(input, ctx, url, body) {
  let buffer = "";
  let raw = "";
  let rawMode = false;
  let started = false;
  let text = "";
  let reasoning = "";
  let finish = null;
  let usage = null;
  let done = false;
  let streamError = null;
  let accumulated = 0;
  let pendingText = "";
  let pendingReasoning = "";
  const calls = [];
  const images = [];
  const audioChunks = [];
  let transcript = "";
  const isMedia = wants(input, "image") || wants(input, "audio");
  const accumulatedLimit = isMedia ? MEDIA_MAX_CHARS : MAX_ACCUMULATED_CHARS;
  const rawLimit = isMedia ? MEDIA_MAX_CHARS + 1000000 : MAX_RAW_CHARS;

  // Applies one decoded SSE data object.
  function apply(obj) {
    if (obj.error) { streamError = httpError(200, JSON.stringify(obj)); return; }
    if (obj.usage) usage = readUsage(obj.usage);
    const choice = Array.isArray(obj.choices) ? obj.choices[0] : null;
    if (!choice) return;
    const delta = choice.delta || {};
    if (typeof delta.content === "string" && delta.content !== "") {
      text += delta.content; pendingText += delta.content; accumulated += delta.content.length;
    }
    const r = typeof delta.reasoning_content === "string" ? delta.reasoning_content :
      (typeof delta.reasoning === "string" ? delta.reasoning : "");
    if (r !== "") { reasoning += r; pendingReasoning += r; accumulated += r.length; }
    if (wants(input, "image")) {
      for (const entry of delta.images || []) {
        const r = imageData(entry);
        if (r.error) { streamError = r.error; return; }
        images.push(r.data); accumulated += r.data.length;
      }
    }
    if (wants(input, "audio") && delta.audio) {
      if (typeof delta.audio.data === "string" && delta.audio.data !== "") { audioChunks.push(delta.audio.data); accumulated += delta.audio.data.length; }
      if (typeof delta.audio.transcript === "string") transcript += delta.audio.transcript;
    }
    for (const frag of delta.tool_calls || []) {
      const index = typeof frag.index === "number" ? frag.index : (frag.id ? calls.length : Math.max(calls.length - 1, 0));
      if (index < 0 || index > 64) { streamError = fail("bad_response", "tool call index out of range", false); return; }
      while (calls.length <= index) calls.push({ id: "", name: "", arguments: "" });
      const target = calls[index];
      if (typeof frag.id === "string" && frag.id !== "") target.id = frag.id;
      if (frag.function) {
        if (typeof frag.function.name === "string") target.name += frag.function.name;
        if (typeof frag.function.arguments === "string") { target.arguments += frag.function.arguments; accumulated += frag.function.arguments.length; }
      }
    }
    if (choice.finish_reason) finish = FINISH_REASONS[choice.finish_reason] || "other";
  }

  // Handles one SSE line.
  function line(l) {
    if (l.indexOf("data:") !== 0) return;
    const payload = l.slice(5).trim();
    if (payload === "[DONE]") { done = true; return; }
    if (payload === "") return;
    let obj;
    try { obj = JSON.parse(payload); } catch (_) { streamError = fail("bad_response", "invalid stream event", false); return; }
    apply(obj);
  }

  let res;
  try {
    res = await http.stream({ method: "POST", url: url, headers: buildHeaders(input, input.stream || wants(input, "audio") ? "text/event-stream" : "application/json"), body: body }, function (chunk) {
      if (ctx.cancelled()) throw new Error("cancelled");
      if (!started) {
        const first = chunk.replace(/^\s+/, "");
        if (first === "") return;
        started = true;
        rawMode = first[0] === "{";
      }
      if (rawMode) {
        raw += chunk;
        if (raw.length > rawLimit) throw new Error("response body too large");
        return;
      }
      buffer += chunk;
      let i;
      while ((i = buffer.indexOf("\n")) >= 0) {
        const l = buffer.slice(0, i).replace(/\r$/, "");
        buffer = buffer.slice(i + 1);
        line(l);
      }
      if (accumulated > accumulatedLimit) throw new Error("response too large");
      if (pendingText !== "") { ctx.emit({ type: "text", delta: pendingText }); pendingText = ""; }
      if (pendingReasoning !== "") { ctx.emit({ type: "reasoning", delta: pendingReasoning }); pendingReasoning = ""; }
    });
  } catch (e) {
    return transportError(e);
  }
  if (res.status !== 200) return httpError(res.status, raw !== "" ? raw : buffer);
  if (rawMode) {
    let parsed;
    try { parsed = JSON.parse(raw); } catch (_) { return fail("bad_response", "response is not JSON", false); }
    if (parsed && parsed.error) return httpError(200, raw);
    return fromCompletion(parsed, input);
  }
  if (buffer.trim() !== "") line(buffer.replace(/\r$/, ""));
  if (pendingText !== "") ctx.emit({ type: "text", delta: pendingText });
  if (pendingReasoning !== "") ctx.emit({ type: "reasoning", delta: pendingReasoning });
  if (streamError) return streamError;
  if (finish === null && !done) return fail("bad_response", "stream ended early", true);
  const out = { content: text, tool_calls: [] };
  for (const c of calls) {
    if (c.name === "") return fail("bad_response", "tool call without a name", false);
    out.tool_calls.push({ id: c.id, name: c.name, arguments: c.arguments === "" ? "{}" : c.arguments });
  }
  if (reasoning !== "") out.reasoning = reasoning;
  const media = mediaList(images, audioChunks, transcript);
  if (media.length > 0) out.media = media;
  if (finish === null) finish = out.tool_calls.length > 0 ? "tool_calls" : "stop";
  return { message: out, finish_reason: finish, usage: usage || { input_tokens: 0, output_tokens: 0 } };
}

// Feature names a provider list may state; anything else is ignored.
const PARAMS = ["tools", "tool_choice", "response_format", "structured_outputs", "strict_tool_schemas", "reasoning"];
const INPUTS = ["text", "image", "file", "audio", "video"];
// "speech" is what OpenRouter calls a TTS model's output; Falco stores it as
// "audio", the modality the rest of the core knows.
const OUTPUTS = ["text", "image", "audio", "speech"];

// Public list used by reference_models. Declared as a destination above.
const REFERENCE_URL = "https://openrouter.ai/api/v1/models";
const MAX_MODELS = 5000;

// Downloads a model list and keeps only the neutral facts the adapter accepts.
async function fetchModels(url, headers) {
  let res;
  try {
    res = await http.request({ method: "GET", url: url, headers: headers });
  } catch (e) {
    return transportError(e);
  }
  if (res.status !== 200) return httpError(res.status, res.body);
  let parsed;
  try { parsed = JSON.parse(res.body); } catch (_) { return fail("bad_response", "response is not JSON", false); }
  const list = parsed && Array.isArray(parsed.data) ? parsed.data : (Array.isArray(parsed) ? parsed : null);
  if (!list) return fail("bad_response", "response has no model list", false);
  const models = [];
  const seen = new Set();
  for (const m of list) {
    if (models.length >= MAX_MODELS) break;
    if (!m || typeof m.id !== "string" || m.id === "" || m.id.length > 200 || seen.has(m.id)) continue;
    seen.add(m.id);
    const entry = { id: m.id };
    if (typeof m.name === "string" && m.name !== "" && m.name.length <= 200) entry.name = m.name;
    // Facts are passed on only when the provider states them. Field names
    // vary between providers, so the common spellings are read.
    for (const key of ["context_length", "context_window", "max_input_tokens"]) {
      if (typeof m[key] === "number" && m[key] > 0) { entry.context_length = Math.floor(m[key]); break; }
    }
    // A per-token price above 1 or below 0 is not a real price; it is dropped.
    const price = (v) => { const n = typeof v === "string" ? Number(v) : v; return typeof n === "number" && isFinite(n) && n > 0 && n <= 1 ? n : 0; };
    if (m.pricing && typeof m.pricing === "object") {
      if (price(m.pricing.prompt) > 0) entry.prompt_price = price(m.pricing.prompt);
      if (price(m.pricing.completion) > 0) entry.completion_price = price(m.pricing.completion);
    }
    const strings = (v, allowed) => Array.isArray(v) ? allowed.filter((a) => v.includes(a)) : [];
    const params = strings(m.supported_parameters, PARAMS);
    if (params.length) entry.params = params;
    const inputs = strings((m.architecture && m.architecture.input_modalities) || m.input_modalities, INPUTS);
    if (inputs.length) entry.inputs = inputs;
    const rawOutputs = strings((m.architecture && m.architecture.output_modalities) || m.output_modalities, OUTPUTS);
    const outputs = [...new Set(rawOutputs.map((o) => (o === "speech" ? "audio" : o)))];
    if (outputs.length) entry.outputs = outputs;
    models.push(entry);
  }
  return { models: models };
}

// Merges model lists by id, keeping the first entry for each id and capping the
// result at MAX_MODELS.
function mergeModels(lists) {
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    for (const m of list) {
      if (seen.has(m.id)) continue;
      seen.add(m.id);
      out.push(m);
      if (out.length >= MAX_MODELS) return out;
    }
  }
  return out;
}

// True when a model entry already carries a context size or a price, so the
// public list is not needed for it.
function hasFacts(m) {
  return Boolean(m.context_length || m.prompt_price || m.completion_price);
}

// Names that mark an embedding model in a list that does not say so itself.
const EMBEDDING_NAME = /embed|(^|[\/:_-])(bge|e5|gte|minilm|mpnet|nomic|mxbai|arctic|jina|granite-emb|snowflake)([\/:_.-]|$)/i;
const MAX_EMBED_INPUTS = 8;
const MAX_EMBED_CHARS = 100000; // all texts of one embed call together

// Keeps the models whose names look like embedding models. A list with no such
// name is returned whole, so a provider that names its models differently can
// still be used (the user then picks one and the test checks it).
function embeddingModels(models) {
  const hits = models.filter(function (m) { return EMBEDDING_NAME.test(m.id); });
  return { models: hits.length > 0 ? hits : models };
}

// True when the base URL points at OpenRouter, which has dedicated lists of
// its embedding and speech models.
function isOpenRouter(settings) {
  return /^https:\/\/openrouter\.ai(\/|$)/i.test(String(settings.base_url));
}

// OpenRouter serves its speech (TTS) models only with this output_modalities
// filter; the default /models list leaves them out.
const SPEECH_FILTER = "?output_modalities=speech";

// Checks an embed request. Returns an error object, or null when acceptable.
function checkEmbed(input) {
  for (const key of Object.keys(input)) {
    if (["settings", "configured_secrets", "model", "input"].indexOf(key) < 0) return fail("unsupported_field", "unknown request field " + key, false);
  }
  if (typeof input.model !== "string" || input.model === "") return fail("invalid_request", "model is required", false);
  if (!Array.isArray(input.input) || input.input.length < 1 || input.input.length > MAX_EMBED_INPUTS ||
      input.input.some(function (t) { return typeof t !== "string" || t === ""; })) {
    return fail("invalid_request", "input must hold 1 to " + MAX_EMBED_INPUTS + " non-empty texts", false);
  }
  if (input.input.reduce(function (n, t) { return n + t.length; }, 0) > MAX_EMBED_CHARS) return fail("request_too_large", "texts are too long", false);
  return null;
}

export default {
  // Creates embeddings for a few texts and returns {vectors: [[...], ...]} in
  // the order of the texts, or an error object.
  async embed(input) {
    const problem = checkEmbed(input);
    if (problem) return problem;
    let res;
    try {
      res = await http.request({
        method: "POST",
        url: endpoint(input.settings, "/embeddings"),
        headers: buildHeaders(input, "application/json"),
        body: JSON.stringify({ model: input.model, input: input.input, encoding_format: "float" }),
      });
    } catch (e) {
      return transportError(e);
    }
    if (res.status !== 200) return httpError(res.status, res.body);
    let parsed;
    try { parsed = JSON.parse(res.body); } catch (_) { return fail("bad_response", "response is not JSON", false); }
    const data = parsed && Array.isArray(parsed.data) ? parsed.data : null;
    if (!data || data.length !== input.input.length) return fail("bad_response", "the reply does not hold one vector per text", false);
    const vectors = new Array(data.length).fill(null);
    for (let i = 0; i < data.length; i++) {
      const d = data[i];
      const at = d && typeof d.index === "number" ? d.index : i;
      if (!d || !Number.isInteger(at) || at < 0 || at >= vectors.length || vectors[at] !== null ||
          !Array.isArray(d.embedding) || d.embedding.length === 0 ||
          d.embedding.some(function (x) { return typeof x !== "number" || !isFinite(x); })) {
        return fail("bad_response", "the reply has a bad index or vector", false);
      }
      vectors[at] = d.embedding;
    }
    return { vectors: vectors };
  },

  // Lists the models that look like embedding models. OpenRouter's own list is
  // used when it answers; otherwise the endpoint's model list is filtered by name.
  async embedding_models(input) {
    if (isOpenRouter(input.settings)) {
      const own = await fetchModels(endpoint(input.settings, "/embeddings/models"), buildHeaders(input, "application/json"));
      if (!own.error && own.models.length > 0) return own;
    }
    const all = await fetchModels(endpoint(input.settings, "/models"), buildHeaders(input, "application/json"));
    return all.error ? all : embeddingModels(all.models);
  },

  // Sends one chat turn and returns the neutral response or an error object.
  // A request for audio output of a speech (TTS) model goes to the audio
  // endpoint instead: chat/completions refuses such models with a 400.
  async chat(input, ctx) {
    const problem = checkRequest(input);
    if (problem) return problem;
    if (wants(input, "audio") && await isSpeechModel(input)) {
      const spoken = await speech(input, ctx);
      if (spoken.error) log.warn("speech failed", { code: spoken.error.code });
      return spoken;
    }
    const body = JSON.stringify(buildBody(input));
    if (body.length > MAX_BODY_CHARS) return fail("request_too_large", "request body exceeds 1 MB", false);
    const url = endpoint(input.settings, "/chat/completions");
    // Media replies are large, so they are always read as a stream of bytes.
    const media = wants(input, "image") || wants(input, "audio");
    const result = input.stream || media ? await chatStream(input, ctx, url, body) : await chatOnce(input, url, body);
    if (result.error) log.warn("chat failed", { code: result.error.code });
    return result;
  },

  // Lists model IDs offered by the endpoint (GET {base_url}/models). For
  // OpenRouter the speech (TTS) models are merged in, because the provider
  // serves them only with an output_modalities filter.
  async list_models(input) {
    const own = await fetchModels(endpoint(input.settings, "/models"), buildHeaders(input, "application/json"));
    if (own.error) return own;
    if (isOpenRouter(input.settings)) {
      const speech = await fetchModels(endpoint(input.settings, "/models" + SPEECH_FILTER), buildHeaders(input, "application/json"));
      if (!speech.error) return { models: mergeModels([own.models, speech.models]) };
    }
    return own;
  },

  // Returns the model facts Falco shows next to a model name. The provider's
  // own list comes first (GET {base_url}/models, with the key, like
  // list_models; for OpenRouter merged with its speech list). OpenRouter's
  // public list is the fallback when the provider cannot answer, and it also
  // fills in sizes and prices when the provider's list has none (OpenAI's does
  // not). The public request never carries the API key: the key is bound to
  // the Base URL only. If both lists fail, the provider's error is returned,
  // because that is the one the user can fix.
  async reference_models(input) {
    const own = await fetchModels(endpoint(input.settings, "/models"), buildHeaders(input, "application/json"));
    const ownSpeech = isOpenRouter(input.settings)
      ? await fetchModels(endpoint(input.settings, "/models" + SPEECH_FILTER), buildHeaders(input, "application/json"))
      : null;
    const ownModels = own.error ? [] : mergeModels([own.models, ownSpeech && !ownSpeech.error ? ownSpeech.models : []]);
    if (ownModels.length > 0 && ownModels.every(hasFacts)) return { models: ownModels.slice(0, MAX_MODELS) };
    const pub = await fetchModels(REFERENCE_URL, { Accept: "application/json" });
    const pubSpeech = await fetchModels(REFERENCE_URL + SPEECH_FILTER, { Accept: "application/json" });
    if (pub.error && pubSpeech.error) {
      log.warn("public model list unavailable", { code: pub.error && pub.error.code });
      return ownModels.length > 0 ? { models: ownModels } : own.error ? own : pub;
    }
    const pubModels = mergeModels([pub.error ? [] : pub.models, pubSpeech.error ? [] : pubSpeech.models]);
    const ids = new Set(ownModels.map((m) => m.id));
    const merged = ownModels.concat(pubModels.filter((m) => !ids.has(m.id)));
    return { models: merged.slice(0, MAX_MODELS) };
  },
};
