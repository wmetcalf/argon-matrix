# argon-matrix browser extension (demo)

The argon-matrix detection engine compiled to WebAssembly, running **client-side in
an MV3 extension**: the content script snapshots each page's DOM into the engine's
native JSON-document shape, the service worker perceptually hashes sampled page
images (`phashRgba`, rosetta-squint) and scans the snapshot against `rules.json`.
Detections show up as a red toolbar badge + popup. **No page content leaves the
machine** — rules in, verdicts out.

## What the demo ruleset catches

```text
phish:credential_form_urgency   password form + "verify your account" language
phish:brand_name_lookalike_host paypa1/micros0ft/g00gle-style hostnames
js:eval_atob_obfuscation        inline eval(atob(...)) (fancy-regex look-ahead tier)
img:brand_logo_lookalike        page image within Hamming 10 of a brand phash (BK-tree)
```

On wasm there is no PCRE2 tier (C + runtime-codegen JIT don't exist there): rules
needing it (`engine:"pcre2"`, `wide` + look-around/back-refs) fail closed at compile
time; the linear engine (WASM SIMD) and fancy-regex cover everything in this demo.

## Load it

1. Build the WebAssembly module from source:

   ```bash
   cd argon_matrix_wasm
   cargo build --release --target wasm32-unknown-unknown
   wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/argon_matrix_wasm.wasm
   cp pkg/argon_matrix_wasm.js pkg/argon_matrix_wasm_bg.wasm ../examples/browser_extension/pkg/
   ```

2. `chrome://extensions` → Developer mode → **Load unpacked** → this directory.

3. Serve the test page (content scripts don't run on `file://` by default):

   ```bash
   python3 -m http.server 8377 -d examples/browser_extension/test_page
   ```

   Open `http://localhost:8377/phish.html` → badge shows **3**
   (`credential_form_urgency`, `eval_atob_obfuscation`, and the visual
   `brand_logo_lookalike` phash match against the canvas-drawn "logo"; the
   lookalike-host rule stays quiet on `localhost` — as it should). Any benign
   page → no badge.

## Files

```text
manifest.json   MV3; module service worker; wasm-unsafe-eval CSP (required for wasm)
content.js      DOM snapshot: url/title/text/forms/links/inline-scripts + 32x32
                image samples (plain arrays — MV3 messaging is JSON)
worker.js       wasm engine: compile rules once, pixels -> phash nodes, scan, badge
rules.json      the demo ruleset (argon-matrix JSON DSL)
popup.html/js   per-tab detections (phosphor theme)
pkg/            wasm-bindgen --target web output (argon_matrix_wasm build)
```
