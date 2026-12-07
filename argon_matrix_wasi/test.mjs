// Proves the FULL engine — PCRE2 included — runs in wasm (WASI), matching the
// byte-exact tiers that bare-wasm (Path A) cannot: `wide` + look-around/back-ref.
// Run: node argon_matrix_wasi/test.mjs [path/to/argon_matrix.wasm]
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadEngine } from "./argon_matrix_engine.mjs";
import { loadEngine as loadDownloadEngine } from "../examples/browser_extension_downloads/argon_matrix_engine.mjs";

const wasm = readFileSync(process.argv[2] ?? new URL("./argon_matrix.wasm", import.meta.url));
const eng = await loadEngine(wasm, { log: () => {} });
const manifest = readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8");
const engineVersion = /^version = "([^"]+)"/m.exec(manifest)[1];

let pass = 0, fail = 0;
const ok = (c, m) => (c ? (pass++, console.log("  ok  " + m)) : (fail++, console.log("FAIL  " + m)));

// UTF-16LE ("wide") bytes for ASCII text.
const wide = (s) => { const o = []; for (const c of Buffer.from(s, "ascii")) { o.push(c, 0); } return Uint8Array.from(o); };

console.log("engine version:", eng.version());

// 1. wide + LOOK-AHEAD over raw bytes — linear can't do look-ahead, fancy is excluded
//    for wide, so this ONLY compiles/matches on the PCRE2 tier. On Path A it throws.
{
  const rs = eng.compile(JSON.stringify([{
    id: "dl:wide_lookahead", name: "wide MZ followed by 'this'", category: "download",
    severity: 70, strings: { s: { buffer: "*", re: "MZ(?=this)", wide: true } }, condition: "s",
  }]));
  ok(eng.scanBytes(rs, "f.bin", wide("MZthis")).detections.length === 1, "wide+lookahead matches wide 'MZthis'");
  ok(eng.scanBytes(rs, "f.bin", wide("MZthat")).detections.length === 0, "wide+lookahead rejects wide 'MZthat'");
  ok(eng.scanBytes(rs, "f.bin", Buffer.from("MZthis")).detections.length === 0, "does NOT match the ascii form");
  eng.freeRuleset(rs);
}

// 2. wide + BACK-REFERENCE over raw bytes (also PCRE2-only).
{
  const rs = eng.compile(JSON.stringify([{
    id: "dl:wide_backref", name: "wide repeated word", category: "download",
    severity: 60, strings: { s: { buffer: "*", re: "(\\w+)\\1", wide: true } }, condition: "s",
  }]));
  ok(eng.scanBytes(rs, "f.bin", wide("abab")).detections.length === 1, "wide+backref matches wide 'abab'");
  ok(eng.scanBytes(rs, "f.bin", wide("abcd")).detections.length === 0, "wide+backref rejects wide 'abcd'");
  eng.freeRuleset(rs);
}

// 3. forced pcre2 engine + the match_limit fail-safe still works in wasm.
{
  const rs = eng.compile(JSON.stringify([{
    id: "dl:pcre", name: "forced pcre2 lookahead", category: "download",
    severity: 50, strings: { s: { buffer: "*", re: "foo(?=bar)", engine: "pcre2" } }, condition: "s",
  }]));
  ok(eng.scanBytes(rs, "f.bin", Buffer.from("xx foobar")).detections.length === 1, "forced pcre2 matches");
  eng.freeRuleset(rs);
}

// 4. classic byte signature (MZ PE header) — the download-scanning bread and butter.
{
  const rs = eng.compile(JSON.stringify([{
    id: "dl:pe_header", name: "PE/DOS executable", category: "download",
    severity: 40, strings: { mz: { buffer: "*", hex: "4D 5A" } }, condition: "mz and uint16(0) == 0x5A4D",
  }]));
  const pe = Uint8Array.from([0x4d, 0x5a, 0x90, 0x00, 0x03]);
  ok(eng.scanBytes(rs, "f.exe", pe).detections.length === 1, "hex+uint16 gate detects an MZ header");
  ok(eng.scanBytes(rs, "f.txt", Buffer.from("hello")).detections.length === 0, "plain text is clean");
  eng.freeRuleset(rs);
}

// 5. perceptual hash from RGBA pixels + a `hamming` rule (the visual tier, in one
//    module alongside PCRE2 — no separate wasm-bindgen build).
{
  const W = 32, H = 32, px = new Uint8Array(W * H * 4);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const i = (y * W + x) * 4, v = Math.min(255, (x + y) * 4);
    px[i] = v; px[i + 1] = Math.min(255, v + 30); px[i + 2] = 200; px[i + 3] = 255;
  }
  const hex = eng.phashRgba(W, H, px, 8);
  ok(/^[0-9a-f]{16}$/.test(hex), "phashRgba returns a 64-bit hex hash (" + hex + ")");
  const rs = eng.compile(JSON.stringify([{
    id: "img:logo", name: "brand logo phash", category: "phishing_visual", severity: 90,
    strings: { h: { buffer: "phash", hamming: hex, max_distance: 6 } }, condition: "h",
  }]));
  ok(eng.scanJson(rs, JSON.stringify({ images: [{ phash: hex }] })).detections.length === 1,
    "hamming rule matches the computed phash");
  eng.freeRuleset(rs);
}

// The WASI and download-extension wrappers must both distinguish scan errors
// from a completed scan with an empty detections array.
for (const [name, makeEngine] of [["WASI", loadEngine], ["download extension", loadDownloadEngine]]) {
  const engine = await makeEngine(wasm);
  ok(engine.version() === engineVersion, name + " reports engine version " + engineVersion);
  const rs = engine.compile("[]");
  try {
    assert.deepEqual(engine.scanJson(rs, "{}"), { detections: [] });
    assert.throws(() => engine.scanJson(rs, "{"), /argon_matrix_scan_json failed/);
    assert.throws(() => engine.scanJson(rs, "{}\0"), /argon_matrix_scan_json failed/);
    assert.deepEqual(engine.scanBytes(rs, "empty.txt", new Uint8Array()), { detections: [] });
    assert.throws(() => engine.scanBytes(0, "empty.txt", new Uint8Array()), /argon_matrix_scan_bytes failed/);
    ok(true, name + " distinguishes scan errors from clean results");
  } finally {
    engine.freeRuleset(rs);
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
