# argon-matrix scanner — pages + downloads (MV3, full engine)

Like the DOM-only demo (`../browser_extension`), but built on the **WASI engine**
(`../../argon_matrix_wasi`) — the *complete* argon-matrix, **PCRE2 included** — so it
adds a **download scanner** on top of page scanning. Everything runs client-side; page
content and download bytes never leave the machine.

Two scanners, one compiled ruleset, one wasm module:

```text
page DOM (content.js snapshot)   content/regex rules + image phash  -> badge + popup
downloaded file bytes            YARA-style signatures, wide strings,
(chrome.downloads.onCreated)     look-around/back-ref (PCRE2 tier)  -> notification + popup
```

The download tier is what bare-wasm (the DOM-only demo) can't do: it needs the
byte-exact PCRE2 engine, which only exists in the WASI build.

## Demo rules

```text
dl:pe_executable        MZ header + uint16(0)==0x5A4D          (hex + integer gate)
dl:wide_injection_api   wide CreateRemoteThread/VirtualAllocEx (wide, byte-exact)
dl:upx_packed           "UPX!" packer marker                   (literal)
dl:script_dropper       eval(atob(...))                        (fancy look-ahead)
phish:credential_form_urgency / brand_name_lookalike_host / img:brand_logo_lookalike
                        (the page/visual rules from the DOM demo)
```

## Load + try it

1. [Build the WASI module](../../argon_matrix_wasi/README.md) and copy `argon_matrix.wasm` into this directory. Then open `chrome://extensions`, enable Developer mode, and choose **Load unpacked**.
2. Serve the test page:

   ```bash
   python3 -m http.server 8080 -d examples/browser_extension_downloads/test_page
   ```

3. Open `http://localhost:8080/` → toolbar badge shows page detections
   (credential-form + the phash brand-logo match).
4. Click **Download update.exe** → the extension scans `sample.bin`'s bytes on
   download and fires a notification: all four `dl:` rules match the crafted sample
   (MZ header + wide `CreateRemoteThread` + `UPX!` + `eval(atob(...))`). The popup
   lists both the page and download results.

`sample.bin` is a harmless 86-byte crafted file (not real malware) — just those four
markers.

## How it works

`worker.js` loads `argon_matrix.wasm` via the portable `argon_matrix_engine.mjs`
(~40-line WASI shim — no `node:wasi`/`browser_wasi_shim`), compiles `rules.json` once,
and:

- on a content-script snapshot → phashes sampled images (`eng.phashRgba`) and
  `eng.scanJson`s the DOM document;
- on `chrome.downloads.onCreated` → fetches the bytes and `eng.scanBytes`; on a hit it
  notifies and attempts `chrome.downloads.cancel`.

## Caveats (demo)

- Download bytes are fetched client-side (`fetch(item.url)`) — fine for http(s) URLs;
  `blob:`/`data:`/CORS-restricted downloads are skipped. A production build would hook
  `onDeterminingFilename` and stream large files in chunks.
- Rebuild `argon_matrix.wasm` with `WASI_SDK=... ../../argon_matrix_wasi/build.sh` and
  copy it here if the engine changes.
