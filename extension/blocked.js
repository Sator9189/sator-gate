// A page load to an AI site while paused lands here. It returns automatically
// only after SATOR Gate confirms the IP is safe again. If SATOR Gate disconnects
// while paused, the block stays held until the user explicitly chooses to proceed.
const ru = !navigator.language.startsWith("en");
let target = location.hash.slice(1);
try { target = decodeURIComponent(target); } catch { /* already plain */ }
document.getElementById("t").textContent = ru ? "Сайт на паузе" : "This site is paused";
document.getElementById("b").textContent = ru
  ? "IP сейчас не тот, поэтому SATOR Gate не пускает сюда. Страница откроется сама, как только VPN снова заработает."
  : "The IP isn't right now, so SATOR Gate holds this site back. The page opens by itself once the VPN is back.";
document.getElementById("u").textContent = target;

const go = () => /^https?:\/\//.test(target) && location.replace(target);
let overrideBtn = null;

function showOverride(show) {
  if (!show) {
    if (overrideBtn) { overrideBtn.remove(); overrideBtn = null; }
    return;
  }
  if (overrideBtn) return;
  overrideBtn = document.createElement("button");
  overrideBtn.type = "button";
  overrideBtn.className = "override";
  overrideBtn.textContent = ru ? "Открыть вручную (SATOR Gate не отвечает)" : "Open anyway (SATOR Gate unreachable)";
  overrideBtn.onclick = async () => {
    await chrome.runtime.sendMessage({ type: "manual-unpause" }).catch(() => null);
    go();
  };
  document.getElementById("why").after(overrideBtn);
}

async function tick() {
  const s = await chrome.runtime.sendMessage({ type: "state" }).catch(() => null);
  if (!s) return;
  if (s.ok && !s.pause) return go();
  if (!s.ok && !s.pause) return go();
  const topEl = document.getElementById("top");
  if (s.lostApp) {
    if (topEl) topEl.className = "top gate-bad";
    if (document.body) document.body.className = "blocked gate-bad";
    document.getElementById("why").textContent = ru
      ? "Связь с приложением SATOR Gate потеряна: блокировка сохраняется до перезапуска."
      : "Connection to SATOR Gate lost: site stays paused until the app returns.";
    showOverride(true);
    return;
  }
  if (topEl) topEl.className = "top gate-warn";
  if (document.body) document.body.className = "blocked gate-warn";
  showOverride(false);
  document.getElementById("why").textContent = s.reason ? (ru ? "Причина: " : "Reason: ") + s.reason : "";
}
setInterval(tick, 1000);
tick();
