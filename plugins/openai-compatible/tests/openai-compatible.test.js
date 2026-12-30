// Node test for the bundled openai-compatible plugin: OpenRouter speech (TTS)
// models appear in list_models with output "audio", and an audio request for
// such a model is routed to /audio/speech (with the preset's voice) and its
// binary reply comes back as one base64 audio media item. Run by
// tests/run.sh with node, next to the copied plugin sources.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

let n = 0;
function check(ok, what) { n++; if (!ok) { console.error("FAIL: " + what); process.exit(1); } }

// loadPlugin evaluates the plugin with the front matter stripped and stub
// http/log globals, and returns { plugin, http }.
function loadPlugin(http) {
  const src = fs.readFileSync(path.join(__dirname, "plugin.js"), "utf8");
  const code = src.slice(src.indexOf("*/") + 2).replace("export default", "module.exports =");
  const ctx = vm.createContext({
    http,
    log: { info() {}, warn() {}, error() {} },
    module: { exports: {} },
  });
  vm.runInContext(code, ctx, { filename: "plugin.js" });
  return ctx.module.exports;
}

// makeHttp stubs the plugin's http helper; handlers decide per URL.
function makeHttp(handlers) {
  const calls = { request: [], stream: [] };
  const http = {
    calls,
    request: async (req) => { calls.request.push(req); return handlers.request(req); },
    stream: async (req, cb) => { calls.stream.push(req); return handlers.stream(req, cb); },
  };
  return http;
}

const OR = "https://openrouter.ai/api/v1";
const ctx = { cancelled: () => false, emit: () => {} };
// Media-call messages carry their labels in the text ("Goal:\n…"), as the
// codec's media compatibility rule builds them.
const input = {
  settings: { base_url: OR },
  configured_secrets: ["api_key"],
  model: "elevenlabs/eleven-v4",
  messages: [
    { role: "system", content: "You are a helpful worker." },
    { role: "user", content: "Goal:\nSay hello to the listener" },
    { role: "user", content: "Instructions:\nBe brief and cheerful" },
  ],
  max_output_tokens: 256,
  stream: false,
  output_modalities: ["audio"],
  options: { audio_voice: "alloy" },
};

// A small binary payload that is not valid UTF-8 (a fake mp3 header).
const PAYLOAD = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xfe, 0xfd]);

function modelsBody(list) { return JSON.stringify({ data: list }); }
const CHAT_MODEL = { id: "openai/gpt-4o", architecture: { input_modalities: ["text"], output_modalities: ["text"] } };
const SPEECH_MODEL = { id: "elevenlabs/eleven-v4", architecture: { input_modalities: ["text"], output_modalities: ["speech"] }, pricing: { prompt: "0.000001", completion: "0.000002" } };
const AUDIO_CHAT_MODEL = { id: "openai/gpt-audio", architecture: { input_modalities: ["text"], output_modalities: ["text", "audio"] } };

(async () => {
  // 1. list_models on OpenRouter merges the speech list and maps speech -> audio.
  {
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models") return { status: 200, body: modelsBody([CHAT_MODEL, AUDIO_CHAT_MODEL]) };
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async () => ({ status: 500, bytes: 0 }),
    });
    const plugin = loadPlugin(http);
    const res = await plugin.list_models({ settings: { base_url: OR } });
    check(!res.error, "list_models has no error: " + JSON.stringify(res.error));
    check(res.models.length === 3, "speech model merged into list, got " + res.models.length);
    const tts = res.models.find((m) => m.id === "elevenlabs/eleven-v4");
    check(tts && JSON.stringify(tts.outputs) === '["audio"]', "speech output mapped to audio: " + JSON.stringify(tts && tts.outputs));
    const chat = res.models.find((m) => m.id === "openai/gpt-audio");
    check(chat && JSON.stringify(chat.outputs) === '["text","audio"]', "chat audio model keeps its outputs");
  }

  // 2. list_models on another provider asks only /models.
  {
    const http = makeHttp({
      request: async (req) => {
        check(req.url === "https://api.openai.com/v1/models", "non-OpenRouter asks only /models, got " + req.url);
        return { status: 200, body: modelsBody([CHAT_MODEL]) };
      },
      stream: async () => ({ status: 500, bytes: 0 }),
    });
    const plugin = loadPlugin(http);
    const res = await plugin.list_models({ settings: { base_url: "https://api.openai.com/v1" } });
    check(res.models && res.models.length === 1, "non-OpenRouter list returned whole");
  }

  // 3. chat with audio on a speech model goes to /audio/speech with the voice,
  //    and the binary reply comes back as one concatenatable base64 media item.
  {
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async (req, cb) => {
        const b64 = PAYLOAD.toString("base64");
        for (let i = 0; i < b64.length; i += 8) await cb(b64.slice(i, i + 8)); // host pieces are multiples of 4
        return { status: 200, bytes: PAYLOAD.length, headers: { "content-type": "audio/mpeg" } };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(input, ctx);
    check(!res.error, "speech call has no error: " + JSON.stringify(res.error));
    check(http.calls.stream.length === 1 && http.calls.stream[0].url === OR + "/audio/speech", "routed to /audio/speech, got " + JSON.stringify(http.calls.stream.map((c) => c.url)));
    check(http.calls.stream[0].b64 === true, "stream asked for b64");
    const sent = JSON.parse(http.calls.stream[0].body);
    // The spoken text is the goal plus instructions without the "Goal:"/"Instructions:" labels.
    check(sent.model === "elevenlabs/eleven-v4" && sent.input === "Say hello to the listener\n\nBe brief and cheerful" && sent.voice === "alloy",
      "audio body has model, unlabeled text and voice: " + JSON.stringify(sent));
    check(http.calls.request.every((r) => !String(r.url).includes("chat/completions")), "chat/completions not used");
    const media = res.message.media[0];
    check(res.message.content === "" && res.finish_reason === "stop", "empty text reply with stop");
    check(media.kind === "audio" && media.description === "Say hello to the listener\n\nBe brief and cheerful" && media.data !== undefined, "audio media item with the unlabeled text as description");
    const back = Buffer.from(media.data, "base64");
    check(back.equals(PAYLOAD), "base64 media decodes to the exact binary bytes");
  }

  // 3b. a bare-PCM reply (OpenRouter's default audio/pcm;rate=...) is returned as
  //     pcm16 chunks with the header's sample rate, which the core wraps in WAV.
  {
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async (req, cb) => {
        const b64 = PAYLOAD.toString("base64");
        await cb(b64);
        return { status: 200, bytes: PAYLOAD.length, headers: { "content-type": "audio/pcm;rate=16000;channels=1" } };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(input, ctx);
    check(!res.error, "pcm speech call has no error: " + JSON.stringify(res.error));
    const media = res.message.media[0];
    check(media.kind === "audio" && media.format === "pcm16" && media.sample_rate === 16000 && media.data === undefined, "pcm item shape: " + JSON.stringify({ f: media.format, r: media.sample_rate }));
    check(Buffer.from(media.chunks[0], "base64").equals(PAYLOAD), "pcm chunks decode to the exact bytes");
  }

  // 3c. a compressed reply is refused with a clear message (the core never
  //     sends Accept-Encoding, so this means the server compressed anyway).
  {
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async (req, cb) => {
        await cb(PAYLOAD.toString("base64"));
        return { status: 200, bytes: PAYLOAD.length, headers: { "content-type": "audio/mpeg", "content-encoding": "gzip" } };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(input, ctx);
    check(res.error && res.error.code === "bad_response" && res.error.message.includes("Content-Encoding: gzip"), "compressed reply refused clearly: " + JSON.stringify(res.error));
  }

  // 4. chat with audio on a chat-audio model still uses /chat/completions with
  //    modalities and the streamed PCM chunks.
  {
    const pcm = Buffer.from([1, 2, 3, 4, 5, 6]).toString("base64");
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async (req, cb) => {
        const reply = JSON.stringify({ choices: [{ message: { content: "", audio: { data: pcm, transcript: "hi" } }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 2 } });
        await cb(reply);
        return { status: 200, bytes: reply.length };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(Object.assign({}, input, { model: "openai/gpt-audio" }), ctx);
    check(!res.error, "chat media call has no error: " + JSON.stringify(res.error));
    check(http.calls.stream[0].url === OR + "/chat/completions", "chat-audio model uses chat/completions");
    const body = JSON.parse(http.calls.stream[0].body);
    check(JSON.stringify(body.modalities) === '["audio"]' && body.audio && body.audio.voice === "alloy" && body.audio.format === "pcm16", "modalities and audio asked: " + JSON.stringify(body));
    const media = res.message.media[0];
    check(media && media.kind === "audio" && media.format === "pcm16" && media.chunks[0] === pcm && media.description === "hi", "pcm chunks and transcript returned");
  }

  // 5. speech endpoint error: the base64 error body is decoded and reported.
  {
    const http = makeHttp({
      request: async (req) => {
        if (req.url === OR + "/models?output_modalities=speech") return { status: 200, body: modelsBody([SPEECH_MODEL]) };
        return { status: 404, body: "{}" };
      },
      stream: async (req, cb) => {
        const errBody = JSON.stringify({ error: { code: 400, message: "model does not support voice" } });
        await cb(Buffer.from(errBody).toString("base64"));
        return { status: 400, bytes: errBody.length };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(input, ctx);
    check(res.error && res.error.code === "invalid_request" && res.error.message.includes("model does not support voice"), "decoded provider error: " + JSON.stringify(res.error));
  }

  // 6. non-OpenRouter provider with audio request keeps the chat endpoint.
  {
    const http = makeHttp({
      request: async () => ({ status: 200, body: modelsBody([CHAT_MODEL]) }),
      stream: async (req, cb) => {
        const reply = JSON.stringify({ choices: [{ message: { content: "ok" }, finish_reason: "stop" }], usage: {} });
        await cb(reply);
        return { status: 200, bytes: reply.length };
      },
    });
    const plugin = loadPlugin(http);
    const res = await plugin.chat(Object.assign({}, input, { settings: { base_url: "https://api.openai.com/v1" }, model: "gpt-4o" }), ctx);
    check(!res.error && http.calls.stream[0].url === "https://api.openai.com/v1/chat/completions", "non-OpenRouter audio still uses chat/completions");
    check(http.calls.request.length === 0, "no speech list fetched for another provider");
  }

  console.log("ok - " + n + " checks");
})().catch((e) => { console.error("FAIL: " + (e && e.stack || e)); process.exit(1); });
