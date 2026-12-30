// Browser module of the Heart engine of the local text-to-speech voice
// plugin. It runs only inside the plugin's sandboxed frame (see
// docs/voice-plugins.md). It loads a tiny speech engine (a 40 kB WebAssembly
// file plus a 2 to 4 MB voice file) from the plugin's hash-checked download
// folder and streams audio as soon as the first sounds are ready. Nothing is
// fetched from anywhere else: the engine's optional eSpeak fallback is switched
// off, so a word missing from its dictionary is spelled out instead (see
// spellUnknown). The frame runtime puts the selected engine's folder in base,
// so this file needs no engine logic of its own and works unchanged in a
// worker.
"use strict";

(() => {
  // Each voice id names a bundled voice file: the fast one and the higher
  // quality one. Voices load on first use so the default stays light.
  const MODELS = { heart: "v2g", heart_hq: "v2f" };
  const players = new Map();
  let lib = null;
  let base = "";

  // lockFetch lets the frame fetch only files from the plugin's own folder.
  // The engine asks for absolute addresses while the folder is given as a path,
  // so both sides are turned into absolute addresses before they are compared.
  function lockFetch() {
    const real = self.fetch.bind(self);
    const here = (self.location && self.location.href) || "http://frame.invalid/";
    const root = new URL(base, here).href;
    self.fetch = (input, init) => {
      const raw = typeof input === "string" ? input : (input && input.url) || String(input);
      let url = "";
      try { url = new URL(raw, here).href; } catch (e) { /* blocked below */ }
      if (url.startsWith(root) && !url.includes("..")) return real(url, init);
      return Promise.reject(new TypeError("blocked request"));
    };
  }

  // load returns the engine for a voice, loading its model file the first time.
  function load(voice) {
    const model = MODELS[voice] || MODELS.heart;
    if (!players.has(model)) {
      const p = lib.loadParadee({
        base,
        model,
        lexicon: "full",
        // The default fallback needs a GPL-licensed phonemiser that is not
        // shipped; refuse it so the engine reports unknown words instead.
        espeak: async () => { throw new Error("no fallback phonemiser"); },
      });
      p.catch(() => players.delete(model));
      players.set(model, p);
    }
    return players.get(model);
  }

  // known remembers words already checked, so repeats cost nothing.
  const known = new Set();

  // spellWord reads a word letter by letter, with spaces so it sounds out.
  function spellWord(w) {
    return w.replace(/[^A-Za-z0-9]/g, "").split("").join(" ");
  }

  // spellUnknown replaces every word the dictionary cannot say with its
  // letters, so one odd name never makes a whole reply fail. It only runs after
  // the plain attempt failed, so normal text pays nothing.
  async function spellUnknown(tts, text) {
    const out = [];
    for (const w of text.split(/\s+/)) {
      if (!known.has(w)) {
        try { await tts.plan(w); known.add(w); } catch (e) { out.push(spellWord(w) || " "); continue; }
      }
      out.push(w);
    }
    return out.join(" ");
  }

  // pieces yields audio chunks for the text. Words the dictionary cannot say
  // are spelled out first, so a later sentence never fails after sound has
  // already started.
  async function* pieces(tts, text, speed) {
    yield* tts.stream(await spellUnknown(tts, text), { speed });
  }

  FalcoVoice.register({
    kind: "tts",

    // init loads the engine code and the default voice.
    async init({ base: b, progress }) {
      base = b;
      lockFetch();
      progress("loading", 0, 1);
      lib = await import(base + "paradee.mjs");
      await load("heart");
      progress("ready", 1, 1);
    },

    // speak streams the text as small audio pieces, so sound starts after the
    // first few milliseconds of work instead of after the whole sentence.
    async speak({ text, voice, speed, signal, emit }) {
      const tts = await load(voice);
      for await (const c of pieces(tts, text, speed || 1)) {
        if (signal.aborted) return;
        emit(c, tts.sampleRate || 24000);
      }
    },
  });
})();
