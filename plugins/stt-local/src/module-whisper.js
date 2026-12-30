// Browser module of the Moonshine and Whisper engines of the local
// speech-to-text voice plugin. It runs only inside the plugin's sandboxed
// frame (see docs/voice-plugins.md). It loads a small English model with the
// Transformers.js runtime and ONNX Runtime WebAssembly files, all served by
// Falco from the hash-checked downloads, and turns 16 kHz audio into text. The
// frame runtime puts the selected engine's folder in base, so the model id
// below names the plugin's folder and the engine's folder under it. It uses one
// thread, so it needs no cross-origin isolation.
"use strict";

(() => {
  let asr = null;

  // noBrowserCache gives the runtime a Cache API that stores nothing. The frame
  // has no storage, and the runtime throws when the API is missing while its
  // browser cache is on; a cache that never holds anything makes it fetch each
  // file from the host, which keeps the verified copies on disk.
  function noBrowserCache() {
    const empty = { match: async () => undefined, put: async () => {}, delete: async () => false, keys: async () => [] };
    const store = { open: async () => empty, match: async () => undefined, has: async () => false, delete: async () => false, keys: async () => [] };
    try { Object.defineProperty(self, "caches", { value: store, configurable: true }); } catch (e) { /* keep going */ }
  }

  FalcoVoice.register({
    kind: "stt",

    // init loads the runtime and the model from base (same-origin files, given
    // as an absolute address so it also works inside a worker). The model id is
    // every folder below /voice/model/: the plugin's own download folder and,
    // for a multi-engine plugin, the engine's folder the frame runtime put in
    // base, so the runtime asks the host for this engine's files only.
    async init({ base, progress }) {
      noBrowserCache();
      const lib = await import(base + "transformers.min.js");
      const env = lib.env;
      env.allowRemoteModels = false;
      env.allowLocalModels = true;
      const root = new URL(base, (self.location && self.location.href) || "http://frame.invalid/");
      env.localModelPath = root.origin + "/voice/model/";
      env.useBrowserCache = false;
      const wasm = env.backends.onnx.wasm;
      wasm.wasmPaths = { mjs: base + "ort-wasm-simd-threaded.jsep.mjs", wasm: base + "ort-wasm-simd-threaded.jsep.wasm" };
      wasm.numThreads = 1;
      wasm.proxy = false;
      const model = root.pathname.split("/").slice(3).filter(Boolean).join("/");
      asr = await lib.pipeline("automatic-speech-recognition", model, {
        dtype: "q8", device: "wasm",
        progress_callback: (p) => progress(p.status || "loading", p.loaded || 0, p.total || 0),
      });
    },

    // transcribe returns the recognised text of mono 16 kHz samples. Whisper
    // hears 30 seconds at a time, so longer audio is cut into windows; other
    // models (Moonshine) take the whole clip.
    async transcribe({ audio }) {
      const whisper = !!(asr.model && asr.model.config && asr.model.config.model_type === "whisper");
      const out = await asr(audio, whisper ? { chunk_length_s: 30 } : {});
      return Array.isArray(out) ? out.map((o) => o.text).join(" ") : out.text;
    },
  });
})();
