# argon-matrix on WASI — the full engine (PCRE2 included) in wasm

Path A (`argon_matrix_wasm/`, `wasm32-unknown-unknown` + wasm-bindgen) gives the
browser the linear + fancy-regex + perceptual-hash tiers, but **not PCRE2** — bare
wasm has no C toolchain, so `wide` + look-around/back-reference rules fail closed
there. This crate is **Path B**: `wasm32-wasip1`, where a C sysroot exists, so PCRE2's
C compiles (interpreter-only — wasm forbids the sljit JIT's runtime codegen) and the
**entire engine, byte-exact tiers and all**, runs in wasm.

That's the tier for **download scanning**: classic YARA-style signatures plus
`wide`/look-around/back-reference over raw file bytes.

## Proof

`node test.mjs` runs the locally built `argon_matrix.wasm` and asserts the PCRE2-only
behaviors match *in wasm*:

```text
wide + look-ahead   MZ(?=this)   matches wide "MZthis", not "MZthat", not ascii
wide + back-ref     (\w+)\1      matches wide "abab", not "abcd"
forced engine:pcre2 foo(?=bar)   matches
hex + uint16 gate   4D 5A …      detects an MZ/PE header; plain text clean
```

All four fail to even compile on Path A (they need PCRE2) — here they pass.

## Why the host is trivial

The module imports only **5** `wasi_snapshot_preview1` syscalls
(`random_get`, `environ_get`, `environ_sizes_get`, `fd_write`, `proc_exit`) and
exports `memory` + the `argon_matrix_*` C ABI. So `argon_matrix_engine.mjs` is a
~40-line hand-rolled shim + linear-memory marshalling — **no `node:wasi`, no
`browser_wasi_shim`** — and it runs UNCHANGED in Node and the browser:

```js
import { loadEngine } from "./argon_matrix_engine.mjs";
const eng = await loadEngine(wasmBytes);          // Uint8Array
const rs  = eng.compile(rulesJson);               // throws on a bad ruleset
const out = eng.scanBytes(rs, "download.bin", u8);// { detections: [...] }
eng.freeRuleset(rs);
```

`scanBytes` and `scanJson` throw on scan failure, including malformed JSON passed
to `scanJson`. A successful scan with no detections returns `{ detections: [] }`.

## Build

Build `argon_matrix.wasm` from source with a [WASI SDK](https://github.com/WebAssembly/wasi-sdk/releases):

```bash
WASI_SDK=/path/to/wasi-sdk ./build.sh
```

It uses the vendored, JIT-disabled `pcre2-sys` (`vendor/pcre2-sys`, wired via
`[patch.crates-io]` in the repo `Cargo.toml`) — one added branch that skips the
sljit JIT on wasm; identical to upstream on every other target, so native builds are
unaffected.

## Wiring into a browser download scanner (MV3)

The engine wrapper is browser-ready as-is; a download-scanning extension is then:

```js
// service worker
import { loadEngine } from "./argon_matrix_engine.mjs";
const eng = await loadEngine(await (await fetch(chrome.runtime.getURL("argon_matrix.wasm"))).arrayBuffer());
const rs  = eng.compile(await (await fetch(chrome.runtime.getURL("rules.json"))).text());

chrome.downloads.onCreated.addListener(async (item) => {
  const bytes = new Uint8Array(await (await fetch(item.url)).arrayBuffer());
  const { detections } = eng.scanBytes(rs, item.filename, bytes);
  if (detections.length) chrome.downloads.cancel(item.id); // + warn the user
});
```

`manifest.json` needs `"downloads"` permission and the `'wasm-unsafe-eval'` CSP (as in
the Path-A `examples/browser_extension`). Fetching the download bytes may require host
permissions / respecting CORS; a production build would hook
`onDeterminingFilename` and stream large files in chunks.

## Notes

- **Interpreter-only PCRE2** on wasm (no JIT). Our `(*LIMIT_MATCH=N)` DoS bound is
  honored *most* precisely by the interpreter, so wasm is the safer configuration.
- `catch_unwind` is a no-op under wasm's default `panic=abort`; the shim surfaces a
  `proc_exit` as a thrown JS error. Valid rules/inputs don't hit it.
