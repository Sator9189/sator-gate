// The tray window. SATOR Gate's native side keeps this page loaded in a hidden
// window and calls satorShow() / satorHide() when the icon is clicked, so
// opening it costs nothing. While shown it polls /api/state once a second.
"use strict";

const PANEL_TOKEN = (() => {
  const qs = new URLSearchParams(location.search);
  const t = qs.get("t");
  if (t) {
    try { sessionStorage.setItem("sator_token", t); } catch (_) {}
    try { history.replaceState(null, "", location.pathname + location.hash); } catch (_) {}
    return t;
  }
  try { return sessionStorage.getItem("sator_token") || ""; } catch (_) { return ""; }
})();

async function authFetch(url, opts = {}, timeoutMs = 4000) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), timeoutMs);
  const headers = { ...(opts.headers || {}) };
  if (PANEL_TOKEN) headers["X-Sator-Token"] = PANEL_TOKEN;
  try {
    const r = await fetch(url, { ...opts, headers, signal: ac.signal });
    const txt = await r.text();
    return {
      ok: r.ok,
      status: r.status,
      statusText: r.statusText,
      text: async () => txt,
      json: async () => JSON.parse(txt),
    };
  } finally {
    clearTimeout(tid);
  }
}

const L = {
  ru: {
    ob_t: "Привет! Настроим за минуту", ob_ip: "Разрешён текущий адрес:", ob_ip_pending: "Текущий адрес (программы ждут на паузе):", ob_q: "Это адрес VPN?", ob_yes: "Да, это VPN", ob_no: "Нет",
    ob_geo_warn: "В этой стране ИИ-сервисы обычно заблокированы. Включите VPN перед подтверждением.",
    ob_yes_note: "Если ваш VPN меняет сервера внутри страны, разрешите всю страну, чтобы программы не вставали на паузу при смене адреса.",
    ob_country_ok: "Страна разрешена: {country}. Нажмите «Готово».",
    ob_ip_ok: "Адрес сохранён в разрешённых. Нажмите «Готово».",
    ob_off: "Тогда включи VPN: как только появится его адрес, нажми «Разрешить этот IP» ниже. До этого программы на паузе.",
    ob_trust_btn: "Доверять этой сети (дома без VPN)",
    ob_trusted_ok: "Сеть добавлена в доверенные. Нажмите «Готово».",
    ob_country: "Разрешить всю страну", ob_apps: "Ещё запущено, защищать?", ob_ping: "",
    ob_ping_d: "", ob_done: "Готово",
    ping_t: "", ping_d: "", ping_yes: "Да", ping_no: "Нет",
    h_ok: "Защита включена", h_frozen: "Приложения на паузе", h_blocked: "Приложения закрыты", h_starting: "Проверяю IP…",
    h_paused: "Защита на паузе", paused_until: "до", paused_forever: "до перезапуска",
    gate_ok: "Ворота открыты", gate_frozen: "Ворота закрыты", gate_blocked: "Ворота заперты", gate_starting: "Проверяю выход", gate_paused: "Охрана отдыхает",
    st_ok: "проход открыт", st_frozen: "пауза", st_starting: "проверка", st_blocked: "закрыто", st_paused: "защита на паузе",
    exit_t: "Выход", kpp: "КПП", behind: "За воротами",
    allowed: "разрешено", not_allowed: "не разрешено", offline: "Нет интернета", checking: "Проверяю…", by_country: "Страна {cc} (IP скрыт)",
    v6_none: "IPv6 закрыт", v6_unverified: "IPv6 не проверен", v6: "IPv6", dns_ok: "DNS в той же стране", dns_leak: "DNS мимо VPN", others: "Другой IP у части сервисов",
    route_ok: "ИИ через VPN", route_partial: "Маршруты ИИ частично", route_bad: "ИИ мимо VPN", direct_bad: "Терминал мимо прокси", pac_tag: "Автопрокси PAC: включите TUN", split_tag: "Раздельный / Smart DNS", direct_l: "Прямой",
    direct_warning: "Прямой адрес не разрешён",
    smartdns_ip_changed: "Домашний IP сменился: обновите привязку в Smart DNS",
    ip_clean: "Провайдер (ISP)", ip_unknown: "Провайдер: нет данных", ip_dc: "Датацентр", ip_risk: "Риск бана", tz_warn: "Часовой пояс", tz_ok: "Часовой пояс ок",
    trust_pill: "Доверие {n}/100", trust_title: "Открыть полный анализ доверия IP для ИИ",
    tz_badge_mac: "Пояс Mac {d}ч от IP", tz_badge_sys: "Пояс {d}ч от IP",
    tz_title: "Часовой пояс системы расходится со страной IP, сайты ИИ это видят",
    ext_chip: "Chrome · вкладки ИИ", ext_on: "на связи",
    mask_ip: "Скрыть IP на экране", unmask_ip: "Показать IP", intel_tune: "Настройки проверки",
    lost_conn: "Связь с SATOR Gate потеряна", cfg_ro: "config.yaml повреждён", enforce_err: "Ошибка паузы процесса",
    trusted: "Доверенная сеть", close_in: "закрою через", sec: "сек", s: "с",
    protect: "Защищаю", frozen_l: "На паузе", none: "Защищаемые приложения не запущены", none_set: "Приложения не выбраны.", choose: "Выбрать",
    unprotected_l: "Запущены, но без защиты",
    running: "работает", frozen: "пауза", blocked: "закрыто", app_err: "ошибка паузы",
    pause: "Пауза", check: "Проверить IP", trust: "Эта сеть\nдоверенная", trusted_a: "Сеть\nдоверенная", panel: "Панель",
    p15: "15 мин", p60: "1 час", pF: "До перезапуска", unpause: "Включить защиту",
    allow_ip: "Разрешить этот IP", allow_country: "Разрешить всю страну", pause15: "Пауза защиты на 15 мин",
    upd: "SATOR Gate", upd_btn: "Обновить", whats: "Что нового", hide: "Скрыть", installing: "Обновляю до", of: "из", mb: "МБ",
    upd_note: "Проверю контрольную сумму и перезапущусь. Защита не выключится.",
    updated: "Обновлено до", all: "Все изменения",
    open: "Открыть панель →", checked: "Проверяю", trusted_t: "Сеть добавлена в доверенные",
  },
  en: {
    ob_t: "Hi! A one-minute setup", ob_ip: "Allowed current address:", ob_ip_pending: "Current address (apps wait paused):", ob_q: "Is this your VPN's address?", ob_yes: "Yes, the VPN", ob_no: "No",
    ob_geo_warn: "AI services are commonly restricted in this country. Turn on your VPN before confirming.",
    ob_yes_note: "If your VPN switches servers within the country, allow the whole country so apps don't pause when the address changes.",
    ob_country_ok: "Country allowed: {country}. Press \"Done\".",
    ob_ip_ok: "Address saved as allowed. Press \"Done\".",
    ob_off: "Then turn the VPN on: once its address shows up, press \"Allow this IP\" below. Until then the apps stay paused.",
    ob_trust_btn: "Trust this network (at home without VPN)",
    ob_trusted_ok: "Network added to trusted. Press \"Done\".",
    ob_country: "Allow the whole country", ob_apps: "Also running, protect them?", ob_ping: "",
    ob_ping_d: "", ob_done: "Done",
    ping_t: "", ping_d: "", ping_yes: "Yes", ping_no: "No",
    h_ok: "Protection is on", h_frozen: "Apps are paused", h_blocked: "Apps are closed", h_starting: "Checking IP…",
    h_paused: "Protection paused", paused_until: "until", paused_forever: "until restart",
    gate_ok: "Gate is open", gate_frozen: "Gate is shut", gate_blocked: "Gate is locked", gate_starting: "Checking the exit", gate_paused: "Guard is off duty",
    st_ok: "way is clear", st_frozen: "paused", st_starting: "checking", st_blocked: "closed", st_paused: "protection paused",
    exit_t: "Exit", kpp: "Checkpoints", behind: "Behind the gate",
    allowed: "allowed", not_allowed: "not allowed", offline: "No internet", checking: "Checking…", by_country: "Country {cc} (IP hidden)",
    v6_none: "IPv6 is off", v6_unverified: "IPv6 unverified", v6: "IPv6", dns_ok: "DNS in the same country", dns_leak: "DNS bypasses the VPN", others: "Some services see another IP",
    route_ok: "AI via VPN", route_partial: "AI routes partial", route_bad: "AI bypasses VPN", direct_bad: "Terminal bypasses proxy", pac_tag: "PAC auto-proxy: enable TUN", split_tag: "Split / Smart DNS", direct_l: "Direct",
    direct_warning: "Direct address outside allowlist",
    smartdns_ip_changed: "Home IP changed: update Smart DNS IP binding",
    ip_clean: "ISP", ip_unknown: "ISP: no data", ip_dc: "Datacenter", ip_risk: "High risk", tz_warn: "Timezone", tz_ok: "Timezone aligned",
    trust_pill: "Trust {n}/100", trust_title: "Open full AI IP trust breakdown",
    tz_badge_mac: "TZ {d}h vs IP", tz_badge_sys: "TZ {d}h vs IP",
    tz_title: "System timezone differs from the IP country; AI sites can see this",
    ext_chip: "Chrome · AI tabs", ext_on: "active",
    mask_ip: "Hide IP on screen", unmask_ip: "Show IP", intel_tune: "Check settings",
    lost_conn: "Connection to SATOR Gate lost", cfg_ro: "config.yaml damaged", enforce_err: "Process pause error",
    trusted: "Trusted network", close_in: "closing in", sec: "sec", s: "s",
    protect: "Protecting", frozen_l: "Paused", none: "No protected apps are running", none_set: "No apps selected.", choose: "Choose",
    unprotected_l: "Running, not protected",
    running: "running", frozen: "paused", blocked: "closed", app_err: "pause error",
    pause: "Pause", check: "Check IP", trust: "Trust this\nnetwork", trusted_a: "Trusted\nnetwork", panel: "Panel",
    p15: "15 min", p60: "1 hour", pF: "Until restart", unpause: "Turn protection on",
    allow_ip: "Allow this IP", allow_country: "Allow the whole country", pause15: "Pause protection for 15 min",
    upd: "SATOR Gate", upd_btn: "Update", whats: "What's new", hide: "Hide", installing: "Updating to", of: "of", mb: "MB",
    upd_note: "I'll check the checksum and restart. Protection stays on.",
    updated: "Updated to", all: "All changes",
    open: "Open the panel →", checked: "Checking", trusted_t: "Network added to trusted",
  },
};

// Icons are the pixel set from pixels.js; "homeok" is the trusted-network shield.
const svg = (n) => pxIcon(n === "homeok" ? "allow" : n === "check" ? "leaks" : n, 24);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const t = (k) => (L[S?.lang] || L.ru)[k] ?? L.en[k] ?? k;
const br = (s) => esc(s).replace(/\n/g, "<br>");

let S = null;
let lastHTML = "";
let pauseOpen = false, notesOpen = false, hiddenUpdate = "";
let timer = null, bgTimer = null, inTimer = null;
let isShown = false;

// Synthesized gate sound (Web Audio, zero audio files, same SATOR square + lowpass voice).
const GATE_CUES = {
  frozen: [[523, 0, 60], [392, 65, 75]],
  ok: [[587, 0, 55], [880, 60, 75]],
  blocked: [[220, 0, 125]],
};
const ALARM_COOLDOWN_MS = 30000;
let audioCtx = null;
let audioOut = null;
let lastAlarmAt = 0;
let prevSoundState = null;

function playGateCue(cue) {
  const notes = GATE_CUES[cue];
  if (!notes) return;
  try {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) return;
    if (!audioCtx) {
      audioCtx = new Ctor();
      const lp = audioCtx.createBiquadFilter();
      lp.type = "lowpass";
      lp.frequency.value = 3200;
      audioOut = audioCtx.createGain();
      audioOut.gain.value = 0.045;
      audioOut.connect(lp).connect(audioCtx.destination);
    }
    const schedule = () => {
      if (!audioCtx || !audioOut || audioCtx.state !== "running") return;
      const t0 = audioCtx.currentTime + 0.01;
      for (const [freq, at, dur] of notes) {
        const osc = audioCtx.createOscillator();
        osc.type = "square";
        osc.frequency.value = freq;
        const g = audioCtx.createGain();
        const start = t0 + at / 1000;
        const end = start + dur / 1000;
        g.gain.setValueAtTime(0, start);
        g.gain.linearRampToValueAtTime(1, start + 0.004);
        g.gain.setValueAtTime(1, Math.max(start + 0.004, end - 0.025));
        g.gain.exponentialRampToValueAtTime(0.001, end);
        osc.connect(g).connect(audioOut);
        osc.start(start);
        osc.stop(end + 0.01);
        osc.onended = () => { osc.disconnect(); g.disconnect(); };
      }
    };
    if (audioCtx.state === "running") {
      schedule();
    } else {
      const asked = performance.now();
      audioCtx.resume().then(() => {
        if (performance.now() - asked <= 300) schedule();
      }).catch(() => {});
    }
  } catch (_) {}
}

function checkGateSound(next) {
  const cur = { status: next.status, reason: next.reason || "", paused: !!next.paused };
  const prev = prevSoundState;
  prevSoundState = cur;
  if (!prev || !next.settings?.sound || cur.paused) return;
  const now = Date.now();
  if (cur.status === "frozen" && cur.reason !== "net" && prev.status !== "frozen") {
    if (now - lastAlarmAt >= ALARM_COOLDOWN_MS) {
      lastAlarmAt = now;
      playGateCue("frozen");
    }
  } else if (cur.status === "blocked" && prev.status !== "blocked") {
    if (now - lastAlarmAt >= ALARM_COOLDOWN_MS) {
      lastAlarmAt = now;
      playGateCue("blocked");
    }
  } else if (cur.status === "ok" && ((prev.status === "frozen" && prev.reason !== "net") || prev.status === "blocked")) {
    playGateCue("ok");
  }
}

// Native bridge: WKWebView message handler on macOS, bound functions on Windows.
function native(msg) {
  try {
    if (window.webkit?.messageHandlers?.satorGate) window.webkit.messageHandlers.satorGate.postMessage(msg);
    else if (window.chrome?.webview) window.chrome.webview.postMessage(JSON.stringify(msg));
  } catch (_) { /* no native side: opened in a browser for testing */ }
}

async function api(op, data = {}) {
  const r = await authFetch("/api/do", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ op, ...data }) }, 15000);
  await refresh();
  return r.ok;
}

function country(c) {
  if (!c) return "";
  return S.goos === "windows" ? `${esc(c.code)} · ${esc(c.name)}` : `${esc(c.flag)} ${esc(c.name)}`;
}

function avatar(name) {
  let h = 0;
  for (const ch of String(name || "")) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return `--av-h:${h}`;
}

function appGlyph(a, size = 16) {
  if (!a.custom) {
    const ic = pxAppIcon(a.id, size);
    if (ic) return ic;
  }
  return esc((a.name || "?")[0]);
}

function isIPMasked() {
  try {
    const v = localStorage.getItem("sator_mask_ip");
    if (v !== null) return v === "1";
  } catch (_) {}
  return S?.settings?.menubar === "icon";
}

function toggleIPMask() {
  const next = !isIPMasked();
  try { localStorage.setItem("sator_mask_ip", next ? "1" : "0"); } catch (_) {}
}

function maskIP(ip) {
  const s = String(ip || "").trim();
  if (!s || !isIPMasked()) return s;
  if (s.includes(":")) {
    const head = s.split(":").slice(0, 2).filter(Boolean).join(":");
    return `${head || "v6"}:••••`;
  }
  const parts = s.split(".");
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.•••.•••` : "•••.•••";
}

let checkAnimUntil = 0;
let checkAnimTimer = null;
function triggerCheckAnim() {
  checkAnimUntil = Date.now() + 700;
  const gate = document.querySelector(".scene-gate");
  if (gate) {
    gate.classList.remove("checking");
    void gate.offsetWidth;
    gate.classList.add("checking");
  }
  clearTimeout(checkAnimTimer);
  checkAnimTimer = setTimeout(() => {
    if (S?.status !== "starting") document.querySelector(".scene-gate")?.classList.remove("checking");
  }, 700);
}

let obAnswer = "", obPing = false;

const GEO_BLOCKED_AI = new Set(["RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"]);

// First start: confirm the current IP is the VPN's before unfreezing, offer the running apps.
function onboardCard() {
  const o = S.onboarding;
  if (!o || !o.pending) return "";
  const ip = S.ip ? `<b>${esc(maskIP(S.ip))}</b>${S.country ? ` · ${country(S.country)}` : ""}` : esc(t("checking"));
  const ipLabel = S.allowedNow ? t("ob_ip") : t("ob_ip_pending");
  const geoBlocked = S.country?.code && GEO_BLOCKED_AI.has(S.country.code.toUpperCase());
  const canConfirmYes = !!(S.ip && !S.offline);
  let q = "";
  if (obAnswer === "") {
    const warn = geoBlocked && !S.allowedNow ? `<div class="note" style="color:var(--warn)">${t("ob_geo_warn")}</div>` : "";
    q = `${warn}<div class="ob-q">${t("ob_q")}</div><div class="b"><button class="btn pri" data-do="ob_yes" ${canConfirmYes ? "" : "disabled"}>${t("ob_yes")}</button><button class="btn" data-do="ob_no">${t("ob_no")}</button></div>`;
  } else if (obAnswer === "yes") {
    const hasCountry = S.country && (S.allow?.countries || []).some((c) => c.code === S.country.code);
    if (S.country && !hasCountry) {
      q = `<div class="note">${t("ob_yes_note")}</div><div class="b"><button class="btn" data-op="allow_current_country">${t("ob_country")} <small>${country(S.country)}</small></button></div>`;
    } else if (hasCountry) {
      q = `<div class="note ob-ok">${t("ob_country_ok").replace("{country}", country(S.country))}</div>`;
    } else {
      q = `<div class="note ob-ok">${t("ob_ip_ok")}</div>`;
    }
  } else if (obAnswer === "trusted" || (obAnswer === "no" && S.network)) {
    q = `<div class="note ob-ok">${t("ob_trusted_ok")}</div>`;
  } else if (obAnswer === "no") {
    const trustBtn = S.netId && !S.network
      ? `<div class="b"><button class="btn" data-do="ob_trust">${t("ob_trust_btn")}</button></div>`
      : "";
    q = `<div class="note">${t("ob_off")}</div>${trustBtn}`;
  }
  const sug = (o.suggest || []).map((a) => `<button class="sug" data-op="toggle_app" data-app="${esc(a.id)}"><span class="av" style="${avatar(a.name)}">${appGlyph(a, 16)}</span>${esc(a.name)} <span>+</span></button>`).join("");
  return `<div class="upd ob"><div class="h"><span class="v">${t("ob_t")}</span></div>
    <div class="ob-ip">${ipLabel} ${ip}</div>${q}
    ${sug ? `<div class="ob-l">${t("ob_apps")}</div><div class="apps">${sug}</div>` : ""}
    <div class="b"><button class="btn ${obAnswer ? "pri" : ""}" data-do="ob_done" ${obAnswer ? "" : "disabled"}>${t("ob_done")}</button></div></div>`;
}

// For people who updated from a version without the count: asked once, nothing is sent until they say yes.
function pingCard() {
  if (S.usagePing !== "ask" || S.onboarding?.pending) return "";
  return `<div class="upd ping"><div class="h"><span class="v">${t("ping_t")}</span></div>
    <div class="note" style="margin:6px 0 10px">${t("ping_d")}</div>
    <div class="b"><button class="btn pri" data-op="usage_ping" data-value="on">${t("ping_yes")}</button><button class="btn" data-op="usage_ping" data-value="off">${t("ping_no")}</button></div></div>`;
}

function updateCard() {
  const u = S.updateInfo;
  if (u && u.version && (u.installing || hiddenUpdate !== u.version)) {
    if (u.installing) {
      const pct = u.total ? Math.min(100, (u.done / u.total) * 100) : 0;
      const size = u.total ? `${(u.done / 1048576).toFixed(1)} ${t("of")} ${(u.total / 1048576).toFixed(1)} ${t("mb")}` : "";
      return `<div class="upd"><div class="h"><span class="v">${t("installing")} ${esc(u.version)}</span><span class="sp"></span><span class="note">${size}</span></div>
        <div class="bar ${u.total ? "" : "unknown"}"><i style="${u.total ? `width:${pct}%` : ""}"></i></div>
        <div class="note">${t("upd_note")}</div></div>`;
    }
    const notes = u.notes || [];
    const shown = notesOpen ? notes : notes.slice(0, 3);
    return `<div class="upd"><div class="h"><span class="new">NEW</span><span class="v">${t("upd")} ${esc(u.version)}</span><span class="sp"></span><button class="x" data-do="hideupd" title="${t("hide")}">×</button></div>
      ${shown.length ? `<ul>${shown.map((n) => `<li><b>${esc(n.title)}</b>${notesOpen && n.text ? ` <span>${esc(n.text)}</span>` : ""}</li>`).join("")}</ul>` : "<div style='height:10px'></div>"}
      <div class="b"><button class="btn pri" data-op="install_update">${t("upd_btn")}</button>${notes.length ? `<button class="btn" data-do="notes">${notesOpen ? t("hide") : t("whats")}</button>` : ""}</div></div>`;
  }
  const w = S.whatsNew;
  if (w && w.version) {
    const notes = w.notes || [];
    return `<div class="upd"><div class="h"><span class="new">✓</span><span class="v">${t("updated")} ${esc(w.version)}</span><span class="sp"></span><button class="x" data-op="dismiss_whatsnew" title="${t("hide")}">×</button></div>
      <ul>${notes.slice(0, 4).map((n) => `<li><b>${esc(n.title)}</b>${n.text ? ` <span>${esc(n.text.length > 90 ? n.text.slice(0, 88) + "…" : n.text)}</span>` : ""}</li>`).join("")}</ul>
      <div class="b"><button class="btn" data-panel="about">${t("all")}</button></div></div>`;
  }
  return "";
}

function hero() {
  const st = S.status;
  const masked = isIPMasked();
  const countdown = st === "frozen" && S.reason !== "net" && !S.paused && !S.settings?.never_close;
  const grace = S.settings.grace || 20;
  // The countdown is a row of cubes, as in the panel (pixels.js).
  const ring = countdown
    ? `<div class="count">${pxBar(S.graceLeft / grace, t("close_in"), Math.min(20, Math.max(6, grace)))}<span>${S.graceLeft} ${t("sec")}</span></div>`
    : "";
  const hasCountryExit = !S.offline && !S.ip && !!S.country?.code && (S.routes || []).some((r) => !r.error && r.countryOnly && r.country);
  const ipText = S.offline ? t("offline") : S.ip ? maskIP(S.ip) : hasCountryExit ? t("by_country").replace("{cc}", S.country.code) : t("checking");
  const where = S.country ? `${country(S.country)} · ${S.allowedNow ? t("allowed") : t("not_allowed")}` : "&nbsp;";
  const intel = S.intel || {};
  const ispRaw = !S.offline && (intel.asn || intel.isp) ? [intel.asn, intel.isp].filter(Boolean).join(" · ") : "";
  const tzDiff = intel.tzDiffHours || 0;
  const tzSign = tzDiff > 0 ? "+" : "";
  const tzKey = S.goos === "darwin" ? "tz_badge_mac" : "tz_badge_sys";
  const tzBadge = !S.offline && intel.tzMismatch
    ? `<span class="tz-pill" title="${esc(t("tz_title"))}">${esc(t(tzKey).replace("{d}", `${tzSign}${tzDiff}`))}</span>`
    : "";
  const trustKnown = !S.offline && S.settings.ip_intel_check && intel.trustLevel && intel.trustLevel !== "unknown";
  const trustCls = intel.trustLevel === "high" ? "ok" : intel.trustLevel === "medium" ? "warn" : "bad";
  const trustPill = trustKnown
    ? `<button class="trust-pill ${trustCls}" data-panel="leaks" title="${esc(t("trust_title"))}">${esc(t("trust_pill").replace("{n}", intel.trustScore))}</button>`
    : "";
  const metaRow = ispRaw || tzBadge || trustPill
    ? `<div class="sc-meta">${ispRaw ? `<span class="sc-isp" title="${esc(ispRaw)}">${esc(ispRaw)}</span>` : ""}${trustPill}${tzBadge}</div>`
    : "";
  const tags = [];
  // The reason is already under the headline of the scene.
  if (S.network) tags.push(`<span class="tag good">${t("trusted")}: ${esc(S.network)}</span>`);
  if (S.splitMode) {
    const dir = S.directCountry ? `${esc(S.directCountry.code)}` : S.directIp ? esc(maskIP(S.directIp)) : "";
    const splitCls = S.allowedNow && !S.offline ? "tag good" : "tag";
    tags.push(`<span class="${splitCls}">${t("split_tag")}${dir ? ` · ${t("direct_l")}: ${dir}` : ""}</span>`);
    if (S.directIpChanged) tags.push(`<span class="tag warn wide">${t("smartdns_ip_changed")}</span>`);
  }
  if (!S.splitMode && S.settings.check_ipv6 && !S.offline && S.ip) {
    if (!S.ip6) tags.push(S.ip6Failed ? `<span class="tag">${t("v6_unverified")}</span>` : `<span class="tag good">${t("v6_none")}</span>`);
    else tags.push(`<span class="tag ${S.reason === "v6" ? "warn" : ""}">${t("v6")}: ${S.country6 ? esc(S.country6.code) : "?"}</span>`);
  }
  if ((S.settings.route_check || S.splitMode) && !S.offline && (S.routes || []).length) {
    const rts = S.routes || [];
    const okRts = rts.filter((r) => !r.error && (r.ip || r.country));
    if (S.reason === "route") tags.push(`<span class="tag warn">${t("route_bad")}</span>`);
    else if (okRts.length === rts.length) tags.push(`<span class="tag good">${t("route_ok")}</span>`);
    else if (okRts.length > 0) tags.push(`<span class="tag warn">${t("route_partial")} (${okRts.length}/${rts.length})</span>`);
  }
  if (!S.paused && S.reason === "direct") tags.push(`<span class="tag warn">${t("direct_bad")}</span>`);
  if (!S.paused && S.directWarning) tags.push(`<span class="tag warn">${t("direct_warning")}</span>`);
  if (!S.paused && S.pac) tags.push(`<span class="tag warn wide">${t("pac_tag")}</span>`);
  if (!S.splitMode && S.dns && S.settings.dns_check !== "off") {
    if (S.dnsLeak) tags.push(`<span class="tag warn">${t("dns_leak")}</span>`);
    else if (S.dnsCountry && S.country) tags.push(`<span class="tag good">${t("dns_ok")}</span>`);
  }
  if (S.settings.ip_intel_check && !S.offline && S.intel && S.intel.risk) {
    if (S.intel.riskReason === "sanctioned") tags.push(`<span class="tag warn">${t("ip_risk")}</span>`);
    else if (S.intel.hosting) tags.push(`<span class="tag warn">${t("ip_dc")}${S.intel.isp ? `: ${esc(S.intel.isp.slice(0, 18))}` : ""}</span>`);
    else if (S.intel.risk === "unknown") tags.push(`<span class="tag warn">${t("ip_unknown")}</span>`);
    else if (S.intel.isp) tags.push(`<span class="tag good">${t("ip_clean")}</span>`);
    if (S.intel.tzMismatch) {
      tags.push(`<span class="tag warn">${t("tz_warn")}: ${tzSign}${tzDiff}${S.lang === "en" ? "h" : "ч"}</span>`);
    } else if (S.intel.risk !== "unknown") {
      tags.push(`<span class="tag good">${t("tz_ok")}</span>`);
    }
  }
  if (S.configReadOnly) tags.push(`<span class="tag warn">${t("cfg_ro")}</span>`);
  if (S.enforceError) tags.push(`<span class="tag warn">${t("enforce_err")}</span>`);
  if (connLost) tags.push(`<span class="tag warn">${t("lost_conn")}</span>`);
  if (S.others && S.others.length) tags.push(`<span class="tag warn">${t("others")}</span>`);
  const cls = S.paused ? "paused" : st;
  let sub = "";
  if (S.paused) sub = S.pausedUntil === "forever" ? t("paused_forever") : `${t("paused_until")} ${esc(S.pausedUntil)}`;
  else if ((st === "frozen" || st === "blocked") && S.reasonText) sub = esc(S.reasonText);
  const maskTitle = masked ? t("unmask_ip") : t("mask_ip");
  return `<div class="scene ${cls}">
    <div class="sc-top"><div class="say"><div class="sc-tag">${t("st_" + cls)}</div><div class="headline">${t("gate_" + cls)}</div>${sub ? `<div class="sub">${sub}</div>` : ""}</div>
      <div class="gatebox">${pxGateScene({ open: cls === "ok" || cls === "paused", paused: S.paused, checking: st === "starting" || Date.now() < checkAnimUntil })}</div></div>
    <div class="sc-exit"><span class="k">${t("exit_t")}</span><button class="mask-btn" data-do="toggle_mask" title="${esc(maskTitle)}" aria-label="${esc(maskTitle)}" aria-pressed="${masked}">${pxIcon(masked ? "eyeOff" : "eye", 14)}</button><span class="where">${where}</span></div>
    ${metaRow}
    <div class="ip ${ipText.length > 16 ? "small" : ""}">${esc(ipText)}</div>${ring}
  </div>
  ${tags.length ? `<div class="lbl">${t("kpp")}</div><div class="cps">${tags.join("")}</div>` : ""}`;
}

function apps() {
  const run = S.apps.filter((a) => a.enabled && a.running);
  const unprot = !S.onboarding?.pending ? S.apps.filter((a) => !a.enabled && a.running && !a.browser && !a.custom) : [];
  const extPaused = S.extActive && !S.paused && (S.status === "frozen" || S.status === "blocked");
  const frozen = run.some((a) => a.status === "frozen") || extPaused;
  const unprotHtml = unprot.length
    ? `<div class="lbl">${t("unprotected_l")}</div><div class="apps">${unprot.map((a) => `<button class="sug" data-op="toggle_app" data-app="${esc(a.id)}"><span class="av" style="${avatar(a.name)}">${appGlyph(a, 16)}</span>${esc(a.name)} <span>+</span></button>`).join("")}</div>`
    : "";
  if (!run.length && !S.extActive) {
    const any = S.apps.some((a) => a.enabled);
    return `<div class="lbl">${t("behind")}</div><div class="none">${any ? t("none") : `${t("none_set")} <button data-panel="apps">${t("choose")}</button>`}</div>${unprotHtml}`;
  }
  const chip = (a) => {
    const st = a.status === "frozen" ? "frozen" : (a.status === "blocked" || a.status === "error") ? "blocked" : "ok";
    const label = a.status === "frozen" ? t("frozen") : a.status === "blocked" ? t("blocked") : a.status === "error" ? "! " + t("app_err") : t("running");
    return `<span class="app ${st}"><span class="av" style="${avatar(a.name)}">${appGlyph(a, 16)}</span>${esc(a.name)} <span class="s">${label}</span></span>`;
  };
  const list = run.map(chip);
  if (S.extActive) {
    list.push(`<span class="app ${extPaused ? "frozen" : "ok"}"><span class="av" style="${avatar("ChromeExt")}">${pxAppIcon("ext", 18)}</span>${esc(t("ext_chip"))} <span class="s">${extPaused ? t("frozen") : t("ext_on")}</span></span>`);
  }
  return `<div class="lbl">${t("behind")}${frozen ? ` · ${t("frozen_l").toLowerCase()}` : ""}</div><div class="apps">${list.join("")}</div>${unprotHtml}`;
}

function actions() {
  if (S.paused) return `<div class="stack"><button class="btn" data-op="unpause">${svg("play")}${t("unpause")}</button></div>`;
  const alarm = (S.status === "frozen" && S.reason !== "net") || S.status === "blocked";
  if (alarm && S.ip && !S.allowedNow && (S.reason === "ip" || S.reason === "v6")) {
    const c = S.country ? `<button class="btn" data-op="allow_current_country">${t("allow_country")} <small>${country(S.country)}</small></button>` : "";
    return `<div class="stack"><button class="btn" data-op="allow_current_ip">${t("allow_ip")}</button>${c}
      <button class="btn" data-op="pause" data-min="15">${t("pause15")}</button></div>`;
  }
  if (alarm && S.reason === "intel") {
    return `<div class="stack"><button class="btn pri" data-panel="settings">${t("intel_tune")}</button>
      <button class="btn" data-do="check">${t("check")}</button>
      <button class="btn" data-op="pause" data-min="15">${t("pause15")}</button></div>`;
  }
  const third = S.network
    ? `<button class="act" data-panel="networks">${svg("homeok")}${br(t("trusted_a"))}</button>`
    : S.netId
      ? `<button class="act" data-do="trust">${svg("home")}${br(t("trust"))}</button>`
      : `<button class="act" data-panel="overview">${svg("panel")}${t("panel")}</button>`;
  return `<div class="acts">
    <button class="act ${pauseOpen ? "on" : ""}" data-do="pause">${svg("pause")}${t("pause")}</button>
    <button class="act" data-do="check">${svg("check")}${t("check")}</button>
    ${third}</div>
    ${pauseOpen ? `<div class="chips"><button data-op="pause" data-min="15">${t("p15")}</button><button data-op="pause" data-min="60">${t("p60")}</button><button data-op="pause" data-min="0">${t("pF")}</button></div>` : ""}`;
}

function render() {
  const html = `<div class="top ${S.paused ? "paused" : S.status}">${pxGate(24)}<b>SATOR <span>Gate</span></b><span class="sp"></span>
      <button class="ib" data-panel="overview" title="${t("panel")}">${svg("panel")}</button></div>
    ${onboardCard() || updateCard() || pingCard()}${hero()}${apps()}${actions()}
    <div class="foot"><button class="open" data-panel="overview">${t("open")}</button><span class="studio" style="font-size:11px">v${esc(S.version)}</span></div>`;
  if (html === lastHTML) return;
  lastHTML = html;
  document.getElementById("pop").innerHTML = html;
  fit();
}

// Tell the native window how tall the content is.
let lastH = 0;
function fit() {
  const el = document.getElementById("pop");
  const h = Math.ceil(el.getBoundingClientRect().height || el.offsetHeight);
  if (h !== lastH) {
    lastH = h;
    native({ op: "resize", height: h });
  }
}

let connFails = 0;
let connLost = false;

async function refresh() {
  try {
    const r = await authFetch("/api/state", {}, 4000);
    if (!r.ok) throw new Error(r.statusText);
    S = await r.json();
    connFails = 0;
    connLost = false;
    checkGateSound(S);
    if (!isShown && !S.settings?.sound && bgTimer) {
      clearInterval(bgTimer);
      bgTimer = null;
    }
    document.documentElement.lang = S.lang;
    render();
  } catch (_) {
    connFails++;
    if (connFails >= 3 && !connLost && S) {
      connLost = true;
      lastHTML = "";
      render();
    }
  }
}

let toastTimer;
function toast(msg) {
  document.querySelector(".toast")?.remove();
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  document.body.appendChild(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.remove(), 2200);
}

document.addEventListener("click", async (e) => {
  const b = e.target.closest("button");
  if (!b || b.disabled) return;
  if (b.dataset.url) {
    await api("open_url", { value: b.dataset.url });
    native({ op: "hide" });
    return;
  }
  if (b.dataset.panel) {
    await api("open_panel", { value: b.dataset.panel });
    native({ op: "hide" });
    return;
  }
  if (b.dataset.op) {
    const op = b.dataset.op;
    if (op === "pause") pauseOpen = false;
    const data = {};
    if (b.dataset.min !== undefined) data.minutes = +b.dataset.min;
    if (b.dataset.value !== undefined) data.value = b.dataset.value;
    if (b.dataset.app !== undefined) data.app = b.dataset.app;
    await api(op, data);
    return;
  }
  switch (b.dataset.do) {
    case "toggle_mask": toggleIPMask(); lastHTML = ""; render(); break;
    case "pause": pauseOpen = !pauseOpen; lastHTML = ""; render(); break;
    case "notes": notesOpen = !notesOpen; lastHTML = ""; render(); break;
    case "hideupd": hiddenUpdate = S.updateInfo.version; lastHTML = ""; render(); break;
    case "ob_yes":
      if (!S.allowedNow) {
        if (!(await api("allow_current_ip"))) break;
      }
      obAnswer = "yes";
      lastHTML = "";
      render();
      break;
    case "ob_no": obAnswer = "no"; await api("onboard_not_vpn"); lastHTML = ""; render(); break;
    case "ob_trust":
      if (await api("trust_network")) {
        obAnswer = "trusted";
        lastHTML = "";
        render();
      }
      break;
    case "ob_done":
      if (!obAnswer) break;
      await api("onboard_done", { value: document.getElementById("obPing")?.checked ? "on" : "off" });
      obAnswer = "";
      lastHTML = "";
      render();
      break;
    case "check": triggerCheckAnim(); toast(t("checked") + "…"); await api("check_now"); break;
    case "trust": if (await api("trust_network")) toast(t("trusted_t")); break;
  }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "obPing") obPing = e.target.checked; // survives the once-a-second re-render
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") native({ op: "hide" });
});

window.satorShow = () => {
  isShown = true;
  pauseOpen = false;
  clearInterval(bgTimer);
  bgTimer = null;
  const pop = document.getElementById("pop");
  // The entrance animation plays once per opening, not on every refresh.
  pop.classList.remove("in");
  void pop.offsetWidth;
  pop.classList.add("in");
  clearTimeout(inTimer);
  inTimer = setTimeout(() => pop.classList.remove("in"), 600);
  refresh();
  clearInterval(timer);
  timer = setInterval(refresh, 1000);
};
window.satorHide = () => {
  isShown = false;
  clearInterval(timer);
  timer = null;
  clearInterval(bgTimer);
  bgTimer = S?.settings?.sound ? setInterval(refresh, 2000) : null;
};

window.addEventListener("storage", (e) => { if (e.key === "sator_mask_ip" && S) { lastHTML = ""; render(); } });
if (navigator.userAgent.includes("Windows")) document.documentElement.classList.add("win");
else if (navigator.userAgent.includes("Mac")) document.documentElement.classList.add("mac");
new ResizeObserver(fit).observe(document.getElementById("pop"));
refresh();
// Opened on its own (in a browser while testing): behave as if shown.
if (!window.webkit?.messageHandlers?.satorGate && !window.chrome?.webview) window.satorShow();
