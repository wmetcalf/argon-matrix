// Show this tab's page scan + this session's download scans (written by worker.js).
function detHtml(detections) {
  if (!detections.length) return `<div class="clean">clean — no detections</div>`;
  return detections
    .map(
      (d) =>
        `<div class="det"><span class="rid">${d.rule_id}</span> <b>risk ${d.risk_score}</b><br>${d.name ?? ""}</div>`
    )
    .join("");
}

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const all = await chrome.storage.session.get(null);

  const page = tab?.id != null ? all[`page:${tab.id}`] : null;
  document.getElementById("page").innerHTML = page
    ? detHtml(page.detections) + `<div class="meta">${new URL(page.url).host}</div>`
    : "no scan yet";

  const dls = Object.entries(all)
    .filter(([k]) => k.startsWith("dl:"))
    .map(([, v]) => v)
    .sort((a, b) => b.at - a.at)
    .slice(0, 8);
  document.getElementById("downloads").innerHTML = dls.length
    ? dls
        .map((d) => {
          const base = String(d.name).split(/[\\/]/).pop();
          return (
            `<div class="meta">${base} · ${d.size}B</div>` +
            (d.detections.length ? detHtml(d.detections) : `<div class="clean">clean</div>`)
          );
        })
        .join("")
    : "none this session";
})();
