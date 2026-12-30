// Node test for the TTS (Local) plugin's browser modules (Kokoro and Heart),
// run with stub runtimes instead of the real libraries. The stubs fail the way
// the real runtime does when the Cache API is missing. It also checks that the
// Kokoro module answers the runtime's model requests locally and blocks every
// other address, that the engine modules address the engine's folder the frame
// runtime put in base, and that Heart streams pieces and spells out words the
// dictionary cannot say. Run by tests/run.sh with node, next to the copied
// module sources.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dir = __dirname;
let n = 0;
function check(ok, what) { n++; if (!ok) { console.error("FAIL: " + what); process.exit(1); } }

// load runs a module source in a fresh fake worker scope with a stub runtime.
// The module's dynamic import is replaced by the stub (test only).
function load(file, runtime) {
  const registered = [];
  const fetched = [];
  const self = { location: { href: "https://falco.test/voice/frame/" }, fetch: (u) => { fetched.push(String(u)); return Promise.resolve("ok"); } };
  const ctx = vm.createContext({ self, FalcoVoice: { register: (m) => registered.push(m) }, Object, Float32Array, Array, TypeError, Promise, String, URL, __import: runtime });
  self.self = self;
  vm.runInContext(fs.readFileSync(path.join(dir, file), "utf8").replace(/\bimport\(/g, "__import("), ctx, { filename: file });
  return { mod: registered[0], self, fetched };
}

// cacheLikeRuntime mimics the model loader: it needs a Cache API to exist.
function cacheUse(self) {
  return async () => {
    if (typeof self.caches === "undefined") throw new Error("Browser cache is not available in this environment.");
    const c = await self.caches.open("x");
    check((await c.match("u")) === undefined, "stub cache never holds files");
    await c.put("u", {});
  };
}

(async () => {
  const base = "/voice/model/tts-test-1/";
  const k = load("module-kokoro.js", async (u) => {
    check(u === base + "kokoro.web.js", "kokoro runtime comes from the plugin folder");
    const use = cacheUse(k.self);
    return {
      env: {},
      KokoroTTS: { from_pretrained: async () => { await use(); return { generate: async () => ({ audio: [0, 0.5], sampling_rate: 24000 }) }; } },
    };
  });
  check(k.mod.kind === "tts", "kokoro registers as tts");
  await k.mod.init({ base, progress: () => {} });
  check(typeof k.self.caches !== "undefined", "kokoro installs a Cache API");
  const out = [];
  await k.mod.speak({ text: "hi", voice: "af_heart", speed: 1, signal: { aborted: false }, emit: (pcm, rate) => out.push([pcm.length, rate]) });
  check(out.length === 1 && out[0][1] === 24000, "kokoro speaks");
  await k.self.fetch("https://huggingface.co/onnx-community/Kokoro-82M-v1.0-ONNX/resolve/main/onnx/model_quantized.onnx");
  await k.self.fetch(base + "x.bin");
  check(k.fetched.join() === base + "onnx/model_quantized.onnx," + base + "x.bin", "model requests are answered locally");
  let blocked = false;
  await k.self.fetch("https://evil.example/x").catch(() => { blocked = true; });
  check(blocked, "other addresses are blocked");

  // The local TTS plugin's engine modules take the engine's folder from base
  // and need no engine logic of their own.
  const ke = load("module-kokoro.js", async (u) => {
    check(u === "/voice/model/tts-local/kokoro/kokoro.web.js", "kokoro engine runtime comes from the engine folder");
    const use = cacheUse(ke.self);
    return {
      env: {},
      KokoroTTS: { from_pretrained: async () => { await use(); return { generate: async () => ({ audio: [0, 0.5], sampling_rate: 24000 }) }; } },
    };
  });
  await ke.mod.init({ base: "/voice/model/tts-local/kokoro/", progress: () => {} });
  await ke.self.fetch("https://huggingface.co/onnx-community/Kokoro-82M-v1.0-ONNX/resolve/main/onnx/model_quantized.onnx");
  check(ke.fetched.pop() === "/voice/model/tts-local/kokoro/onnx/model_quantized.onnx", "kokoro engine model requests stay in the engine folder");

  const he = load("module-heart.js", async (u) => {
    check(u === "/voice/model/tts-local/heart/paradee.mjs", "heart engine code comes from the engine folder");
    return {
      loadParadee: async (o) => {
        check(o.base === "/voice/model/tts-local/heart/", "heart model files come from the engine folder");
        return { sampleRate: 24000, plan: async () => [], stream: async function* () { yield new Float32Array(1); } };
      },
    };
  });
  await he.mod.init({ base: "/voice/model/tts-local/heart/", progress: () => {} });
  check(he.mod.kind === "tts", "heart engine module registers as tts");

  // Heart streams pieces, and spells out a word the dictionary cannot say.
  const spoken = [];
  const h = load("module-heart.js", async (u) => {
    check(u === "/voice/model/tts-heart-1/paradee.mjs", "heart engine comes from the plugin folder");
    return {
      loadParadee: async (o) => {
        check(o.lexicon === "full" && typeof o.espeak === "function", "heart switches the eSpeak fallback off");
        return {
          sampleRate: 24000,
          plan: async (w) => { if (w === "Xzyqor") throw new Error("no fallback"); return []; },
          stream: async function* (t) {
            spoken.push(t);
            if (t.includes("Xzyqor")) throw new Error("no fallback");
            yield new Float32Array(3); yield new Float32Array(2);
          },
        };
      },
    };
  });
  check(h.mod.kind === "tts", "heart registers as tts");
  await h.mod.init({ base: "/voice/model/tts-heart-1/", progress: () => {} });
  const pcs = [];
  await h.mod.speak({ text: "Hi Xzyqor ok", voice: "heart", speed: 1, signal: { aborted: false }, emit: (p, r) => pcs.push([p.length, r]) });
  check(pcs.length === 2 && pcs[0][1] === 24000, "heart emits each piece");
  check(spoken.length === 1 && spoken[0] === "Hi X z y q o r ok", "heart spells out unknown words");
  await h.self.fetch("https://falco.test/voice/model/tts-heart-1/models/v2g.pdn");
  check(h.fetched.pop() === "https://falco.test/voice/model/tts-heart-1/models/v2g.pdn", "heart allows its own absolute addresses");
  let hb = false;
  await h.self.fetch("https://evil.example/x").catch(() => { hb = true; });
  check(hb, "heart blocks other addresses");

  // The stubs themselves must fail without the fix, or the checks prove nothing.
  const bare = {};
  await cacheUse(bare)().then(() => check(false, "stub should fail without caches"), (e) => check(/not available/.test(e.message), "stub fails without caches"));
  console.log("ok " + n + " checks");
})();
