// argon-matrix demo — content script.
//
// Builds a DOM snapshot (a JSON document in the engine's native input shape) and
// posts it to the service worker, which runs the wasm engine over it. Nothing here
// leaves the browser: the snapshot goes to the extension's own worker, not a server.
//
// Buffers produced (rule authors match on these names):
//   url, title, text          — page identity + visible text
//   html                      — serialized form markup (credential-form rules)
//   links[]                   — outbound hrefs
//   scripts[]                 — inline script bodies (obfuscation rules)
//   images[].{src,pixels,...} — small images sampled for perceptual hashing; the
//                               worker turns pixels into images[].phash nodes.

const MAX_TEXT = 64 * 1024;
const MAX_SCRIPT = 16 * 1024;
const MAX_IMAGES = 6;
const IMG_SAMPLE = 32; // sample size fed to phash (needs >= 32px for 8x8 phash)

function sampleImage(img) {
  // Draw at natural size when tiny (logo-sized), else downscale to IMG_SAMPLE².
  const w = img.naturalWidth, h = img.naturalHeight;
  if (!w || !h || w < 16 || h < 16) return null; // skip icons/spacers
  const s = Math.min(IMG_SAMPLE, w, h);
  const canvas = document.createElement("canvas");
  canvas.width = s;
  canvas.height = s;
  const ctx = canvas.getContext("2d");
  try {
    ctx.drawImage(img, 0, 0, s, s);
    const data = ctx.getImageData(0, 0, s, s).data;
    // chrome.runtime messaging is JSON — TypedArrays don't survive; ship a plain
    // array (s=32 → 4KB of numbers per image, capped at MAX_IMAGES).
    return { src: img.currentSrc || img.src, w: s, h: s, pixels: Array.from(data) };
  } catch (e) {
    return null; // tainted canvas (cross-origin without CORS) — skip
  }
}

function snapshot() {
  const forms = Array.from(document.querySelectorAll("form"))
    .map((f) => f.outerHTML)
    .join("\n")
    .slice(0, MAX_TEXT);
  const scripts = Array.from(document.querySelectorAll("script:not([src])"))
    .map((s) => (s.textContent || "").slice(0, MAX_SCRIPT))
    .filter((t) => t.length > 0)
    .slice(0, 20);
  const links = Array.from(document.querySelectorAll("a[href]"))
    .map((a) => a.href)
    .slice(0, 200);
  const images = Array.from(document.images)
    .map(sampleImage)
    .filter(Boolean)
    .slice(0, MAX_IMAGES);
  return {
    url: location.href,
    title: document.title,
    text: (document.body ? document.body.innerText : "").slice(0, MAX_TEXT),
    html: forms,
    links,
    scripts,
    images,
  };
}

// document_idle → the DOM is settled enough for a first pass.
try {
  chrome.runtime.sendMessage({ kind: "snapshot", doc: snapshot() });
} catch (e) {
  // extension reloaded mid-page — harmless
}
