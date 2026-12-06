// argon-matrix scanner (pages + downloads) — MV3 service worker.
//
// Loads the FULL engine (WASI module, PCRE2 included) via the portable ~40-line
// host, compiles rules.json once, and runs two scanners entirely client-side:
//   * page DOM snapshots (from content.js) — content/regex rules + image phash
//   * downloaded files' bytes (chrome.downloads) — YARA-style byte signatures,
//     wide strings, look-around/back-reference (the PCRE2 tier)

import { loadEngine } from "./argon_matrix_engine.mjs";

let enginePromise = null;
async function engine() {
  if (!enginePromise) {
    enginePromise = (async () => {
      const wasm = await (await fetch(chrome.runtime.getURL("argon_matrix.wasm"))).arrayBuffer();
      const eng = await loadEngine(new Uint8Array(wasm), { log: () => {} });
      const rulesText = await (await fetch(chrome.runtime.getURL("rules.json"))).text();
      const rs = eng.compile(rulesText);
      return { eng, rs };
    })();
  }
  return enginePromise;
}

// ---- page DOM scanning (mirrors the DOM-only demo, now on the WASI engine) ----

async function scanPage(doc, tabId) {
  const { eng, rs } = await engine();
  const images = (doc.images || []).map((im) => {
    let phash = null;
    try {
      phash = eng.phashRgba(im.w, im.h, Uint8Array.from(im.pixels), 8);
    } catch (e) {
      /* bad sample */
    }
    return { src: im.src, phash };
  });
  const scanDoc = {
    url: doc.url, title: doc.title, text: doc.text, html: doc.html,
    links: doc.links, scripts: doc.scripts, images,
  };
  const { detections } = eng.scanJson(rs, JSON.stringify(scanDoc));
  const n = detections.length;
  chrome.action.setBadgeText({ tabId, text: n ? String(n) : "" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: n ? "#cc0000" : "#00000000" });
  await chrome.storage.session.set({
    [`page:${tabId}`]: { url: doc.url, at: Date.now(), detections },
  });
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.kind === "snapshot" && sender.tab?.id) {
    scanPage(msg.doc, sender.tab.id).catch((e) => console.error("page scan failed:", e));
  }
});

// ---- download scanning (the new tier: raw file bytes on the PCRE2 engine) ----

async function scanDownload(item) {
  // Fetch the bytes client-side (demo: works for http(s) URLs; a production build
  // would hook onDeterminingFilename and stream large files in chunks).
  let bytes;
  try {
    bytes = new Uint8Array(await (await fetch(item.url)).arrayBuffer());
  } catch (e) {
    return; // e.g. blob:/data: or CORS-restricted — skip in the demo
  }
  const { eng, rs } = await engine();
  const name = item.filename || item.url;
  const { detections } = eng.scanBytes(rs, name, bytes);
  const rec = { url: item.url, name, size: bytes.length, at: Date.now(), detections };
  await chrome.storage.session.set({ [`dl:${item.id}`]: rec });
  if (detections.length) {
    chrome.notifications?.create(`dl-${item.id}`, {
      type: "basic",
      iconUrl: "icon.png",
      title: `⚠ download flagged: ${name.split(/[\\/]/).pop()}`,
      message: detections.map((d) => `${d.rule_id} (risk ${d.risk_score})`).join("\n").slice(0, 300),
    });
    // A real scanner would offer to cancel; onCreated fires early enough to try:
    if (typeof item.id === "number") chrome.downloads.cancel(item.id).catch(() => {});
  }
}

chrome.downloads.onCreated.addListener((item) => {
  scanDownload(item).catch((e) => console.error("download scan failed:", e));
});
