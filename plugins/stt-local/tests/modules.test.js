// Node test for the STT (Local) plugin's browser module (shared by the
// Moonshine and Whisper engines), run with a stub runtime instead of the real
// library. The stub fails the way the real runtime does when the Cache API is
// missing or the browser cache is left on. It also checks that the module
// names every folder below /voice/model/ as the model id, so a multi-engine
// plugin's runtime asks for the selected engine's files under the engine's
// folder. Run by tests/run.sh with node, next to the copied module sources.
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
  const w = load("module-whisper.js", async () => {
    const env = { backends: { onnx: { wasm: {} } }, useBrowserCache: true };
    return {
      env,
      pipeline: async () => {
        if (env.useBrowserCache) throw new Error("the browser cache was left on");
        await cacheUse(w.self)();
        return async () => ({ text: "hello" });
      },
    };
  });
  check(w.mod.kind === "stt", "whisper registers as stt");
  await w.mod.init({ base: "/voice/model/stt-test/", progress: () => {} });
  check(await w.mod.transcribe({ audio: new Float32Array(10) }) === "hello", "whisper transcribes");

  // The local STT plugin's shared module names every folder below
  // /voice/model/ as the model id, so a multi-engine plugin's runtime asks
  // for the selected engine's files under the engine's folder.
  const sttModels = [];
  const sttEnvs = [];
  const wl = load("module-whisper.js", async () => {
    const env = { backends: { onnx: { wasm: {} } }, useBrowserCache: true };
    return {
      env,
      pipeline: async (task, model) => {
        if (env.useBrowserCache) throw new Error("the browser cache was left on");
        await cacheUse(wl.self)();
        sttModels.push(model);
        sttEnvs.push(env);
        return async () => ({ text: "hello" });
      },
    };
  });
  check(wl.mod.kind === "stt", "local stt module registers as stt");
  await wl.mod.init({ base: "/voice/model/stt-local/moonshine/", progress: () => {} });
  check(sttModels[0] === "stt-local/moonshine", "engine model id names the plugin and engine folders");
  check(sttEnvs[0].localModelPath === "https://falco.test/voice/model/", "model files stay under /voice/model/");
  check(await wl.mod.transcribe({ audio: new Float32Array(10) }) === "hello", "local stt module transcribes");

  // The stubs themselves must fail without the fix, or the checks prove nothing.
  const bare = {};
  await cacheUse(bare)().then(() => check(false, "stub should fail without caches"), (e) => check(/not available/.test(e.message), "stub fails without caches"));
  console.log("ok " + n + " checks");
})();
