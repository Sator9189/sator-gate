// On an AI site: asks the extension once a second whether to pause, tells the
// page script (main.js) to cut connections, and covers the tab while paused.
(() => {
  const ru = !navigator.language.startsWith("en");
  const T = ru
    ? {
        t: "Вкладка на паузе",
        b: "SATOR Gate остановил эту вкладку, пока IP не тот. Как только VPN снова заработает, вкладка продолжит работу сама, закрывать её не нужно.",
        why: "Причина",
        lostWhy: "Связь с приложением SATOR Gate потеряна: блокировка сохраняется до перезапуска.",
        unpause: "Открыть вручную (SATOR Gate не отвечает)",
      }
    : {
        t: "This tab is paused",
        b: "SATOR Gate stopped this tab while the IP is wrong. Once the VPN is back, this tab carries on by itself, no need to close anything.",
        why: "Reason",
        lostWhy: "Connection to SATOR Gate lost: site stays paused until the app returns.",
        unpause: "Open anyway (SATOR Gate unreachable)",
      };

  const GATE_FRAME = "M0 0h2v1h-2zM3 0h2v1h-2zM6 0h1v1h-1zM8 0h2v1h-2zM11 0h2v1h-2zM0 1h13v1h-13zM0 2h2v1h-2zM11 2h2v1h-2zM0 3h2v1h-2zM11 3h2v1h-2zM0 4h2v1h-2zM11 4h2v1h-2zM0 5h2v1h-2zM11 5h2v1h-2zM0 6h2v1h-2zM11 6h2v1h-2zM0 7h2v1h-2zM11 7h2v1h-2zM0 8h2v1h-2zM11 8h2v1h-2zM0 9h2v1h-2zM11 9h2v1h-2zM0 10h2v1h-2zM11 10h2v1h-2zM0 11h2v1h-2zM11 11h2v1h-2zM0 12h2v1h-2zM11 12h2v1h-2z";
  const GATE_DOORS = "M2 2h4v1h-4zM7 2h4v1h-4zM2 3h4v1h-4zM7 3h4v1h-4zM2 4h4v1h-4zM7 4h4v1h-4zM2 6h4v1h-4zM7 6h4v1h-4zM2 7h4v1h-4zM7 7h4v1h-4zM2 8h4v1h-4zM7 8h4v1h-4zM2 10h4v1h-4zM7 10h4v1h-4zM2 11h4v1h-4zM7 11h4v1h-4zM2 12h4v1h-4zM7 12h4v1h-4z";
  const SVG_NS = "http://www.w3.org/2000/svg";

  let paused = false;
  let unpausing = false;
  let host = null;

  function buildGateSvg() {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "px gate");
    svg.setAttribute("width", "28");
    svg.setAttribute("height", "28");
    svg.setAttribute("viewBox", "0 0 13 13");
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("aria-hidden", "true");
    const frame = document.createElementNS(SVG_NS, "path");
    frame.setAttribute("d", GATE_FRAME);
    frame.setAttribute("fill", "var(--brand)");
    const doors = document.createElementNS(SVG_NS, "path");
    doors.setAttribute("d", GATE_DOORS);
    doors.setAttribute("fill", "var(--doors)");
    svg.append(frame, doors);
    return svg;
  }

  function cover(on, reason, lostApp) {
    if (!on) {
      host?.remove();
      host = null;
      return;
    }
    if (!host) {
      host = document.createElement("sator-gate-pause");
      const root = host.attachShadow({ mode: "closed" });
      const style = document.createElement("style");
      style.textContent = `
        :host {
          all: initial;
          --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
          --display: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI Variable Display", "Segoe UI", system-ui, sans-serif;
          --card: #FFFFFF;
          --text: #202A36;
          --muted: #5B6472;
          --line: #E2E0E8;
          --soft: #EFEEF4;
          --soft-hover: #E3E1EC;
          --brand: #1560E0;
          --ink: #0E50C4;
          --warn: #C27A12;
          --t-warn: #FBE6D5;
          --ti-warn: #8F4512;
          --scrim: rgba(23, 33, 46, .45);
          color-scheme: light;
        }
        @media (prefers-color-scheme: dark) {
          :host {
            --card: #253447;
            --text: #F4F6FA;
            --muted: #AAB8CA;
            --line: #3B4D63;
            --soft: #34465B;
            --soft-hover: #3F546D;
            --brand: #8CB8FF;
            --ink: #9CC3FF;
            --warn: #E0A53A;
            --t-warn: #4A382C;
            --ti-warn: #F2C39E;
            --scrim: rgba(11, 16, 24, .62);
            color-scheme: dark;
          }
        }
        * { box-sizing: border-box; }
        .wrap {
          position: fixed; inset: 0; z-index: 2147483647; display: grid; place-items: center; padding: 20px;
          background: var(--scrim); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px);
          font: 14px/1.45 var(--sans); color: var(--text); -webkit-font-smoothing: antialiased;
          animation: in .22s cubic-bezier(.2,.8,.2,1) both;
        }
        @keyframes in { from { opacity: 0 } to { opacity: 1 } }
        .card {
          --doors: var(--warn);
          position: relative; width: min(480px, 100%); background: var(--card); color: var(--text);
          border: 1px solid var(--line); border-radius: 18px; padding: 28px;
          box-shadow: 0 30px 80px -30px rgb(32 42 54 / .35);
        }
        .card.lost { --doors: var(--muted); }
        .card::before, .card::after {
          content: ""; position: absolute; width: 12px; height: 12px; color: var(--ink);
          background: linear-gradient(currentColor, currentColor) 0 0 / 12px 4px no-repeat,
                      linear-gradient(currentColor, currentColor) 0 0 / 4px 12px no-repeat;
        }
        .card::before { left: 10px; top: 10px; }
        .card::after { right: 10px; bottom: 10px; transform: rotate(180deg); }
        .top { display: flex; align-items: center; gap: 10px; font: 650 15px var(--display); letter-spacing: -.02em; color: var(--text); }
        .top b span { color: var(--ink); }
        svg.px { display: block; flex: none; shape-rendering: crispEdges; }
        .state {
          display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 8px;
          background: var(--t-warn); color: var(--ti-warn); font-weight: 700; margin-top: 18px;
        }
        .dot { width: 8px; height: 8px; background: var(--warn); flex: none; animation: pulse 2s steps(2, end) infinite; }
        @keyframes pulse { 50% { opacity: .45 } }
        p { margin: 12px 0 0; color: var(--muted); }
        .why { font-size: 13px; }
        .why:empty { display: none; }
        button.override {
          font: inherit; font-weight: 600; cursor: pointer; margin-top: 16px; padding: 10px 14px;
          border-radius: 10px; border: 1px solid var(--line); background: var(--soft); color: var(--text);
          transition: transform .1s, background .15s, border-color .15s;
        }
        button.override:hover { background: var(--soft-hover); border-color: var(--ink); }
        button.override:active { transform: translateY(1px); }
        button.override:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
        button.override[hidden] { display: none; }
        @media (prefers-reduced-motion: reduce) {
          .wrap, .dot, button.override { animation: none !important; transition: none !important; }
        }
      `;

      const wrap = document.createElement("div");
      wrap.className = "wrap";
      const card = document.createElement("div");
      card.className = "card";

      const top = document.createElement("div");
      top.className = "top";
      const brand = document.createElement("b");
      brand.append("SATOR ");
      const brandSpan = document.createElement("span");
      brandSpan.textContent = "Gate";
      brand.appendChild(brandSpan);
      top.append(buildGateSvg(), brand);

      const state = document.createElement("div");
      state.className = "state";
      const dot = document.createElement("span");
      dot.className = "dot";
      const stateTitle = document.createElement("span");
      stateTitle.textContent = T.t;
      state.append(dot, stateTitle);

      const body = document.createElement("p");
      body.className = "body";
      body.textContent = T.b;

      const why = document.createElement("p");
      why.className = "why";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "override";
      btn.hidden = true;
      btn.textContent = T.unpause;
      btn.addEventListener("click", async () => {
        unpausing = true;
        paused = false;
        cover(false);
        window.postMessage({ source: "sator-gate-extension", pause: false }, "*");
        try {
          await chrome.runtime.sendMessage({ type: "manual-unpause" }).catch(() => null);
        } finally {
          unpausing = false;
        }
      });

      card.append(top, state, body, why, btn);
      wrap.appendChild(card);
      root.append(style, wrap);

      host._card = card;
      host._why = why;
      host._btn = btn;
      (document.body || document.documentElement).appendChild(host);
    }

    if (lostApp) {
      host._card.className = "card lost";
      host._why.textContent = T.lostWhy;
      host._btn.hidden = false;
    } else {
      host._card.className = "card";
      host._why.textContent = reason ? `${T.why}: ${reason}` : "";
      host._btn.hidden = true;
    }
  }

  async function tick() {
    if (unpausing) return;
    let s;
    try {
      s = await chrome.runtime.sendMessage({ type: "state" });
    } catch {
      clearInterval(timer); // the extension was updated or removed
      return;
    }
    if (unpausing) return;
    const want = !!(s && s.pause && s.siteEnabled !== false);
    if (want !== paused) {
      paused = want;
      window.postMessage({ source: "sator-gate-extension", pause: paused }, "*");
    }
    cover(paused, s && s.reason, !!(s && s.lostApp));
  }
  const timer = setInterval(tick, 1000);
  tick();
})();
