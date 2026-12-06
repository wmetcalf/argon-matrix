// Show the current tab's last scan result (written by worker.js).
(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  const key = `scan:${tab.id}`;
  const stored = await chrome.storage.session.get(key);
  const scan = stored[key];
  const out = document.getElementById("out");
  if (!scan) return;
  if (!scan.detections.length) {
    out.innerHTML = `<div class="clean">clean — no detections</div>`;
  } else {
    out.innerHTML = scan.detections
      .map(
        (d) =>
          `<div class="det"><span class="rid">${d.rule_id}</span> <b>risk ${d.risk_score}</b><br>${d.name ?? ""}</div>`
      )
      .join("");
  }
  if (scan.diagnostics?.any_capped) {
    out.innerHTML += `<div class="diag">⚠ scan hit resource caps — result may be partial</div>`;
  }
  out.innerHTML += `<div class="diag">${new URL(scan.url).host} · ${new Date(scan.at).toLocaleTimeString()}</div>`;
})();
