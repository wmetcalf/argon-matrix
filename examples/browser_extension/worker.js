// argon-matrix demo — MV3 service worker.
//
// Holds the compiled ruleset in wasm memory (compile once per worker life), receives
// DOM snapshots from the content script, turns sampled image pixels into phash
// buffers, scans, and surfaces detections via the toolbar badge + popup storage.

import init, { WasmRuleSet, phashRgba, version } from "./pkg/argon_matrix_wasm.js";

let enginePromise = null;

async function engine() {
  if (!enginePromise) {
    enginePromise = (async () => {
      await init(); // fetches/instantiates the wasm module (extension-local)
      const rulesUrl = chrome.runtime.getURL("rules.json");
      const rules = await (await fetch(rulesUrl)).text();
      const rs = new WasmRuleSet(rules);
      console.log(`argon-matrix ${version()} ruleset compiled`);
      return rs;
    })();
  }
  return enginePromise;
}

function buildDoc(doc) {
  // Replace raw pixel samples with phash hex nodes the `hamming` rules match on.
  const images = (doc.images || []).map((im) => {
    let phash = null;
    try {
      phash = phashRgba(im.w, im.h, Uint8Array.from(im.pixels), 8);
    } catch (e) {
      /* bad sample — skip */
    }
    return { src: im.src, phash };
  });
  return {
    url: doc.url,
    title: doc.title,
    text: doc.text,
    html: doc.html,
    links: doc.links,
    scripts: doc.scripts,
    images,
  };
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.kind !== "snapshot" || !sender.tab?.id) return;
  const tabId = sender.tab.id;
  (async () => {
    const rs = await engine();
    const scanDoc = buildDoc(msg.doc);
    const res = rs.scanJson(JSON.stringify(scanDoc));
    const n = res.detections.length;
    chrome.action.setBadgeText({ tabId, text: n ? String(n) : "" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: n ? "#cc0000" : "#00000000" });
    await chrome.storage.session.set({
      [`scan:${tabId}`]: {
        url: msg.doc.url,
        at: Date.now(),
        detections: res.detections,
        diagnostics: res.diagnostics,
      },
    });
  })().catch((e) => console.error("argon-matrix scan failed:", e));
});

// Clean up per-tab results when tabs go away.
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove(`scan:${tabId}`);
});
