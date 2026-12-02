import { DEFAULT_SITES, clean } from "./sites.js";

const ru = !navigator.language.startsWith("en");
const T = ru ? {
  ok: "IP в порядке, ИИ-сайты работают", pause: "ИИ-сайты на паузе", none: "SATOR Gate не запущен",
  lostHold: "Связь с SATOR Gate потеряна: ИИ-сайты остаются на паузе",
  lostHoldNote: "Запустите приложение SATOR Gate или снимите паузу вручную.",
  rulesErr: "Ошибка установки сетевых правил Chrome",
  manualUnpause: "Снять паузу вручную",
  noneNote: "Без приложения SATOR Gate вкладки не защищены. Запустите SATOR Gate на компьютере.",
  pauseNote: "Вернутся сами, как только VPN снова заработает.",
  sites: "Что ставить на паузу", extra: "Свои сайты блокируются на уровне сети; открытые вкладки с ними лучше перезагрузить.",
  rtcAbout: "Браузер может показать сайтам ваш настоящий адрес через WebRTC, даже когда весь остальной трафик идёт через VPN или прокси.",
  check: "Проверить", fixOn: "Закрыть утечку", fixOff: "Вернуть как было", checking: "Проверяю…",
  rtcNone: "WebRTC не выдаёт сайтам ни одного адреса. Утечки нет.",
  rtcSame: "WebRTC показывает тот же адрес, что и VPN: ", rtcLeak: "Утечка: WebRTC показывает сайтам адрес ",
  rtcLeak2: ", он не совпадает с адресом VPN. Нажмите «Закрыть утечку».", rtcUnknown: "WebRTC видит адрес ", rtcUnknown2: ". Запустите SATOR Gate, чтобы сравнить его с IP.",
  fixed: "Готово: WebRTC больше не выдаёт адрес в обход прокси и VPN.",
} : {
  ok: "IP is fine, AI sites work", pause: "AI sites are paused", none: "SATOR Gate isn't running",
  lostHold: "SATOR Gate unreachable: AI sites stay paused",
  lostHoldNote: "Restart the SATOR Gate desktop app or unpause manually.",
  rulesErr: "Failed to apply Chrome network rules",
  manualUnpause: "Unpause manually",
  noneNote: "Without the SATOR Gate desktop app, tabs are not protected. Start SATOR Gate on your computer.",
  pauseNote: "They carry on by themselves once the VPN is back.",
  sites: "What to pause", extra: "Your own sites are blocked at the network level; reload their open tabs.",
  rtcAbout: "A browser can show sites your real address through WebRTC even when all other traffic goes through the VPN or a proxy.",
  check: "Check", fixOn: "Close the leak", fixOff: "Undo", checking: "Checking…",
  rtcNone: "WebRTC gives sites no address at all. No leak.",
  rtcSame: "WebRTC shows the same address as the VPN: ", rtcLeak: "Leak: WebRTC shows sites the address ",
  rtcLeak2: ", not the VPN's. Press \"Close the leak\".", rtcUnknown: "WebRTC sees the address ", rtcUnknown2: ". Start SATOR Gate to compare it with the IP.",
  fixed: "Done: WebRTC no longer gives out an address around the proxy and VPN.",
};
const $ = (id) => document.getElementById(id);
let S = null;

async function renderState() {
  S = await chrome.runtime.sendMessage({ type: "state" });
  const heldLost = !S.ok && !!S.pause && !!S.lostApp;
  const cls = S.rulesError ? "warn" : heldLost ? "warn" : !S.ok ? "" : S.pause ? "warn" : "ok";
  const gateCls = (S.rulesError || S.pause) ? "gate-warn" : S.ok ? "gate-ok" : "gate-off";
  if (document.body) document.body.className = "popup " + gateCls;
  const topEl = $("top");
  if (topEl) topEl.className = "top " + gateCls;
  $("state").className = "state " + cls;
  $("stateText").textContent = S.rulesError ? T.rulesErr : heldLost ? T.lostHold : !S.ok ? T.none : S.pause ? T.pause : T.ok;
  $("ip").textContent = S.ok && S.ip ? `${S.country?.flag || ""} ${S.ip}` : "";
  $("stateNote").textContent = S.rulesError ? S.rulesError : heldLost ? T.lostHoldNote : !S.ok ? T.noneNote : S.pause ? (S.reason ? S.reason + ". " : "") + T.pauseNote : "";
  const btn = $("manualUnpause");
  if (btn) {
    btn.hidden = !heldLost;
    btn.textContent = T.manualUnpause;
  }
  $("ver").textContent = S.ok ? "SATOR Gate " + (S.version || "") : "";
}

async function renderSites() {
  const { off = [], extra = [] } = await chrome.storage.local.get(["off", "extra"]);
  $("sites").innerHTML = "";
  for (const d of [...DEFAULT_SITES, ...extra]) {
    const l = document.createElement("label");
    l.className = "site";
    l.innerHTML = `<input type="checkbox" ${off.includes(d) ? "" : "checked"}><span></span>`;
    l.querySelector("span").textContent = d;
    l.querySelector("input").addEventListener("change", async (e) => {
      const cur = (await chrome.storage.local.get("off")).off || [];
      const next = e.target.checked ? cur.filter((x) => x !== d) : [...new Set([...cur, d])];
      await chrome.storage.local.set({ off: next });
      await chrome.runtime.sendMessage({ type: "sites-changed" });
    });
    $("sites").appendChild(l);
  }
  $("extraNote").textContent = extra.length ? T.extra : "";
}

$("addSite").addEventListener("click", async () => {
  const d = clean($("newSite").value);
  if (!d) return;
  const { extra = [] } = await chrome.storage.local.get("extra");
  if (!extra.includes(d) && !DEFAULT_SITES.includes(d)) await chrome.storage.local.set({ extra: [...extra, d] });
  $("newSite").value = "";
  await chrome.runtime.sendMessage({ type: "sites-changed" });
  renderSites();
});

// The addresses WebRTC would hand a site: ask a public STUN server, as a page would.
async function webrtcAddresses() {
  const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  const found = new Set();
  let sawCandidate = false;
  let gatheringDone = false;
  pc.createDataChannel("k");
  const done = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(), 2500);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        gatheringDone = true;
        clearTimeout(timer);
        resolve();
      }
    };
    pc.onicecandidate = (e) => {
      if (!e.candidate) {
        gatheringDone = true;
        clearTimeout(timer);
        resolve();
        return;
      }
      sawCandidate = true;
      const c = e.candidate.candidate;
      const m = c && / typ srflx/.test(c) && c.match(/ (\d+\.\d+\.\d+\.\d+|[0-9a-f:]+:[0-9a-f:]+) \d+ typ/i);
      if (m) found.add(m[1]);
    };
  });
  await pc.setLocalDescription(await pc.createOffer());
  await done;
  pc.close();
  return { ips: [...found], ok: gatheringDone || sawCandidate };
}

$("rtcCheck").addEventListener("click", async () => {
  $("rtcResult").textContent = T.checking;
  $("rtcResult").style.color = "";
  const res = await webrtcAddresses().catch(() => ({ ips: [], ok: false }));
  await renderState();
  if (!res.ok && !res.ips.length) {
    $("rtcResult").textContent = ru ? "Не удалось проверить WebRTC (таймаут или нет ответа STUN)." : "Could not verify WebRTC (timeout or no STUN response).";
    return;
  }
  const ips = res.ips;
  if (!ips.length) {
    const curPol = await policy.get({}).catch(() => ({}));
    if (curPol?.value === "disable_non_proxied_udp") {
      return ($("rtcResult").textContent = T.rtcNone);
    }
    return ($("rtcResult").textContent = ru
      ? "Внешний адрес через STUN не получен (возможно, WebRTC ограничен или STUN недоступен)."
      : "No public WebRTC address returned (WebRTC may be restricted or STUN unreachable).");
  }
  if (!S.ok) return ($("rtcResult").textContent = T.rtcUnknown + ips.join(", ") + T.rtcUnknown2);
  const leak = ips.find((ip) => ip !== S.ip && ip !== S.ip6);
  $("rtcResult").textContent = leak ? T.rtcLeak + leak + T.rtcLeak2 : T.rtcSame + ips.join(", ");
  $("rtcResult").style.color = leak ? "var(--bad)" : "";
});

const policy = chrome.privacy.network.webRTCIPHandlingPolicy;
async function renderFix() {
  const { value } = await policy.get({});
  const on = value === "disable_non_proxied_udp";
  $("rtcFix").textContent = on ? T.fixOff : T.fixOn;
  $("rtcFix").className = on ? "" : "pri";
  return on;
}
$("rtcFix").addEventListener("click", async () => {
  if (await renderFix()) {
    const { prevRtcPolicy } = await chrome.storage.local.get("prevRtcPolicy");
    if (prevRtcPolicy && prevRtcPolicy !== "default" && prevRtcPolicy !== "disable_non_proxied_udp") {
      await policy.set({ value: prevRtcPolicy });
    } else {
      await policy.clear({});
    }
    await chrome.storage.local.remove("prevRtcPolicy");
  } else {
    const cur = await policy.get({});
    if (cur?.value && cur.value !== "disable_non_proxied_udp") {
      await chrome.storage.local.set({ prevRtcPolicy: cur.value });
    }
    await policy.set({ value: "disable_non_proxied_udp" });
    $("rtcResult").textContent = T.fixed;
    $("rtcResult").style.color = "";
  }
  renderFix();
});

$("manualUnpause")?.addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "manual-unpause" }).catch(() => null);
  await renderState();
});

$("hSites").textContent = T.sites;
$("rtcAbout").textContent = T.rtcAbout;
$("rtcCheck").textContent = T.check;
renderState();
renderSites();
renderFix();
setInterval(renderState, 1500);
