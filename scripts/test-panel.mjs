import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pixelsSrc = fs.readFileSync(path.join(root, "internal/ui/panel/pixels.js"), "utf8");
const appSrcFull = fs.readFileSync(path.join(root, "internal/ui/panel/app.js"), "utf8");
const popSrcFull = fs.readFileSync(path.join(root, "internal/ui/panel/pop.js"), "utf8");

function loadPanelVM() {
  const cut = appSrcFull.indexOf("document.addEventListener(");
  const appSrc = cut > 0 ? appSrcFull.slice(0, cut) : appSrcFull;
  const ctx = {
    location: { search: "", pathname: "/", hash: "" },
    sessionStorage: { getItem: () => "", setItem: () => {} },
    localStorage: { getItem: () => "", setItem: () => {} },
    history: { replaceState: () => {} },
    navigator: { language: "ru-RU" },
    document: {
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
      documentElement: { dataset: {} },
    },
    window: { addEventListener: () => {}, matchMedia: () => ({ matches: false, addEventListener: () => {} }) },
    fetch: async () => ({ ok: true, text: async () => "{}" }),
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    URLSearchParams,
    AbortController,
    Set,
    Map,
    Date,
    Math,
    JSON,
    String,
    Number,
    Array,
    Object,
    RegExp,
    console,
  };
  vm.createContext(ctx);
  vm.runInContext(
    pixelsSrc +
      "\n" +
      appSrc +
      `
countries = [
  { code: "NL", name: "Нидерланды", flag: "🇳🇱" },
  { code: "US", name: "США", flag: "🇺🇸" },
  { code: "DE", name: "Германия", flag: "🇩🇪" },
  { code: "RU", name: "Россия", flag: "🇷🇺" }
];
globalThis.__panel = {
  setS: (next) => { S = next; },
  evalRouteInState,
  routeMapCard,
  leakFindings,
  globalBanners,
  settings,
  overview,
  networks,
  allowNowCard,
  ruleEditor,
};
`,
    ctx,
  );
  return ctx.__panel;
}

function loadPopVM() {
  const cut = popSrcFull.indexOf("document.addEventListener(");
  const popSrc = cut > 0 ? popSrcFull.slice(0, cut) : popSrcFull;
  const ctx = {
    location: { search: "", pathname: "/", hash: "" },
    sessionStorage: { getItem: () => "", setItem: () => {} },
    localStorage: { getItem: () => "", setItem: () => {} },
    history: { replaceState: () => {} },
    navigator: { language: "ru-RU" },
    document: {
      getElementById: () => null,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
      documentElement: { dataset: {} },
    },
    window: { addEventListener: () => {}, matchMedia: () => ({ matches: false, addEventListener: () => {} }) },
    fetch: async () => ({ ok: true, text: async () => "{}" }),
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval: () => {},
    URLSearchParams,
    AbortController,
    Set,
    Map,
    Date,
    Math,
    JSON,
    String,
    Number,
    Array,
    Object,
    RegExp,
    console,
  };
  vm.createContext(ctx);
  vm.runInContext(
    pixelsSrc +
      "\n" +
      popSrc +
      `
globalThis.__pop = {
  setS: (next) => { S = next; },
  hero,
  onboardCard,
};
`,
    ctx,
  );
  return ctx.__pop;
}

test("panel evaluates per-app app_rules with distinct exits and empty shared allowlist", () => {
  const p = loadPanelVM();
  p.setS({
    lang: "ru",
    goos: "darwin",
    version: "0.3.1",
    status: "ok",
    reason: "",
    allowedNow: true,
    splitMode: true,
    offline: false,
    paused: false,
    ip: "64.137.54.87",
    country: { code: "NL", name: "Нидерланды", flag: "🇳🇱" },
    directIp: "95.165.12.44",
    directCountry: { code: "RU", name: "Россия", flag: "🇷🇺" },
    allow: { ips: [], countries: [] },
    settings: { check_interval: 60, grace: 15, route_check: true, check_ipv6: false, ip_intel_check: false },
    stats: { days: [{ date: "2026-12-08", saves: 1, freezes: 0, blocks: 0, frozen_seconds: 0 }] },
    apps: [
      { id: "claude", name: "Claude", enabled: true, running: true, status: "ok", rule: { ips: ["64.137.54.87"], countries: [] } },
      { id: "codex", name: "Codex", enabled: true, running: true, status: "ok", rule: { ips: ["64.49.12.139"], countries: [] } },
    ],
    routes: [
      { service: "Claude", ip: "64.137.54.87", country: "NL" },
      { service: "ChatGPT", ip: "64.49.12.139", country: "US" },
    ],
  });

  assert.equal(p.evalRouteInState("Claude", "64.137.54.87", "NL", "RU", false).allowed, true);
  assert.equal(p.evalRouteInState("ChatGPT", "64.49.12.139", "US", "RU", false).allowed, true);
  assert.equal(p.evalRouteInState("Claude", "64.49.12.139", "US", "RU", false).allowed, false);

  const ov = p.overview();
  assert.ok(!ov.includes("cp blocked"), "overview KPP must not show blocked on valid per-app exits");
  assert.ok(ov.includes("2/2 через VPN"));

  const rm = p.routeMapCard(null);
  assert.ok(rm.includes("Разделение / Smart DNS работает"));
  assert.ok(!rm.includes("Часть ИИ идёт напрямую"));
});

test("panel shows amber unverified status across route map, findings, KPP, and rule editor for exact-IP Antigravity", () => {
  const p = loadPanelVM();
  p.setS({
    lang: "ru",
    goos: "darwin",
    version: "0.3.1",
    status: "frozen",
    reason: "unconfirmed",
    reasonText: "IP не подтверждён",
    allowedNow: false,
    splitMode: true,
    offline: false,
    paused: false,
    graceLeft: 15,
    ip: "64.137.54.87",
    country: { code: "NL", name: "Нидерланды", flag: "🇳🇱" },
    directIp: "95.165.12.44",
    directCountry: { code: "RU", name: "Россия", flag: "🇷🇺" },
    allow: { ips: [], countries: [] },
    settings: { check_interval: 60, grace: 15, route_check: true, check_ipv6: false, ip_intel_check: false, never_close: true },
    stats: { days: [{ date: "2026-12-08", saves: 0, freezes: 1, blocks: 0, frozen_seconds: 5 }] },
    apps: [
      { id: "claude", name: "Claude", enabled: true, running: true, status: "ok", rule: { ips: ["64.137.54.87"], countries: [] } },
      { id: "antigravity", name: "Antigravity", enabled: true, running: true, status: "frozen", rule: { ips: ["185.10.10.10"], countries: [] } },
    ],
    routes: [
      { service: "Claude", ip: "64.137.54.87", country: "NL" },
      { service: "Antigravity", country: "DE", countryOnly: true },
    ],
  });

  const ov = p.overview();
  assert.ok(ov.includes("Страна DE (IP скрыт)"));

  const rm = p.routeMapCard(null);
  assert.ok(rm.includes("Маршруты активны (IP скрыт: 1)"));
  assert.ok(!rm.includes("rm-split-ok"));

  const findings = p.leakFindings({
    splitMode: true,
    v4: [{ ip: "95.165.12.44", country: "RU", allowed: false }],
    dns: { ip: "77.88.8.8", country: "RU" },
    routes: [
      { service: "AI: Claude", ip: "64.137.54.87", country: "NL", allowed: true, unverifiedIp: false },
      { service: "AI: Antigravity", country: "DE", countryOnly: true, allowed: true, unverifiedIp: true },
    ],
  });
  const routeFinding = findings.find((f) => f[1] === "Маршруты ИИ");
  assert.ok(routeFinding);
  assert.equal(routeFinding[0], "warn");
  assert.ok(routeFinding[2].includes("Точный IP скрыт"));

  const ed = p.ruleEditor({ id: "antigravity", name: "Antigravity", rule: { ips: ["185.10.10.10"], countries: [] } });
  assert.ok(ed.includes("X-Country"));
});

test("panel and tray distinguish live Google route from unreachable fallback services when S.ip is empty", () => {
  const p = loadPanelVM();
  const pop = loadPopVM();

  const allowedCountryState = {
    lang: "ru",
    goos: "darwin",
    version: "0.3.1",
    status: "ok",
    reason: "",
    allowedNow: true,
    splitMode: true,
    offline: false,
    paused: false,
    ip: "",
    country: { code: "DE", name: "Германия", flag: "🇩🇪" },
    directIp: "95.165.12.44",
    directCountry: { code: "RU", name: "Россия", flag: "🇷🇺" },
    allow: { ips: [], countries: [{ code: "DE", name: "Германия", flag: "🇩🇪" }] },
    settings: { check_interval: 60, grace: 15, route_check: true, check_ipv6: false, ip_intel_check: false },
    stats: { days: [{ date: "2026-12-08", saves: 1, freezes: 0, blocks: 0, frozen_seconds: 0 }] },
    apps: [{ id: "antigravity", name: "Antigravity", enabled: true, running: true, status: "ok", rule: null }],
    routes: [
      { service: "Claude", error: true },
      { service: "ChatGPT", error: true },
      { service: "Antigravity", country: "DE", countryOnly: true },
    ],
  };

  p.setS(allowedCountryState);
  pop.setS(allowedCountryState);

  const ov1 = p.overview();
  assert.ok(!ov1.includes("проверяю…"));
  assert.ok(ov1.includes("1/3 через VPN"));
  assert.ok(ov1.includes("Antigravity (DE) · молчит: Claude, ChatGPT"));

  const rm1 = p.routeMapCard(null);
  assert.ok(rm1.includes("Частично: 1/3"));
  assert.ok(rm1.includes("Через VPN / Smart DNS"));
  assert.ok(rm1.includes("Нет ответа"));

  const al1 = p.allowNowCard();
  assert.ok(!al1.includes("проверяю…"));
  assert.ok(al1.includes("Страна DE (IP скрыт)"));

  const hero1 = pop.hero();
  assert.ok(!hero1.includes("Проверяю…"));
  assert.ok(hero1.includes("Страна DE (IP скрыт)"));
  assert.ok(hero1.includes("Маршруты ИИ частично (1/3)"));

  // Exact-IP rule on the same probe dataset: remains unconfirmed!
  p.setS({
    ...allowedCountryState,
    status: "frozen",
    reason: "unconfirmed",
    reasonText: "IP не подтверждён",
    allowedNow: false,
    graceLeft: 15,
    allow: { ips: ["185.10.10.10"], countries: [] },
    settings: { ...allowedCountryState.settings, never_close: true },
  });
  const ov2 = p.overview();
  assert.ok(ov2.includes("Страна DE (IP скрыт) · молчит: Claude, ChatGPT"));
  const rm2 = p.routeMapCard(null);
  assert.ok(rm2.includes("Частично: 1/3"));
  assert.ok(rm2.includes("Страна DE (IP скрыт)"));
});

test("panel and tray surface PAC warnings, terminal proxy bypass, and paused first-run onboarding", () => {
  const p = loadPanelVM();
  const pop = loadPopVM();

  const proxyBypassState = {
    lang: "ru",
    goos: "darwin",
    version: "0.3.4",
    status: "frozen",
    reason: "direct",
    reasonText: "терминал идёт мимо прокси VPN",
    allowedNow: true,
    splitMode: false,
    offline: false,
    paused: false,
    graceLeft: 15,
    ip: "64.137.54.87",
    country: { code: "NL", name: "Нидерланды", flag: "🇳🇱" },
    directIp: "95.165.12.44",
    directCountry: { code: "RU", name: "Россия", flag: "🇷🇺" },
    proxy: "http://127.0.0.1:7890",
    pac: "http://127.0.0.1:7890/pac",
    allow: { ips: ["64.137.54.87"], countries: [] },
    settings: { check_interval: 60, grace: 15, route_check: false, check_ipv6: false, ip_intel_check: false, never_close: true },
    stats: { days: [{ date: "2026-12-23", saves: 0, freezes: 1, blocks: 0, frozen_seconds: 5 }] },
    apps: [
      { id: "claude", name: "Claude", enabled: true, running: true, status: "frozen", rule: null },
      { id: "chrome", name: "Google Chrome", browser: true, enabled: true, running: true, status: "ok", rule: null },
    ],
    routes: [],
  };

  p.setS(proxyBypassState);
  pop.setS(proxyBypassState);

  const banners = p.globalBanners();
  assert.ok(banners.includes("Включён автопрокси PAC:"));
  assert.ok(banners.includes("http://127.0.0.1:7890/pac"));

  const ov = p.overview();
  assert.ok(ov.includes("терминал мимо прокси"));

  const pacFindings = p.leakFindings({
    splitMode: false,
    proxy: "",
    pac: "http://127.0.0.1:7890/pac",
    v4: [{ ip: "95.165.12.44", country: "RU", allowed: false }],
    v6off: true,
  });
  const directFinding = pacFindings.find((f) => f[1] === "Программы без прокси");
  assert.ok(directFinding);
  assert.equal(directFinding[0], "warn");
  assert.ok(directFinding[2].includes("PAC"));

  const popHero = pop.hero();
  assert.ok(popHero.includes("Терминал мимо прокси"));
  assert.ok(popHero.includes("Автопрокси PAC: включите TUN"));

  pop.setS({
    ...proxyBypassState,
    pac: "",
    proxy: "",
    reason: "ip",
    allowedNow: false,
    ip: "95.165.12.44",
    country: { code: "RU", name: "Россия", flag: "🇷🇺" },
    onboarding: { pending: true, suggest: [{ id: "codex", name: "Codex" }] },
  });
  const ob = pop.onboardCard();
  assert.ok(ob.includes("Текущий адрес (программы ждут на паузе):"));
  assert.ok(ob.includes("В этой стране ИИ-сервисы обычно заблокированы"));
});

test("route map leaves the country unknown for a known direct IP", () => {
  const panel = loadPanelVM();
  panel.setS({
    lang: "ru",
    ip: "64.137.54.87",
    country: { code: "NL", name: "Нидерланды" },
    proxy: "http://127.0.0.1:7890",
    directIp: "95.24.1.1",
    directCountry: null,
  });
  const map = panel.routeMapCard(null);
  assert.match(map, /95\.24\.1\.1/);
  assert.match(map, /class="rm-cc">\?<\/div>/);
  assert.doesNotMatch(map, /Нидерланды/);
});

test("direct check modes render in settings, deep check and tray", () => {
  const panel = loadPanelVM();
  const pop = loadPopVM();
  const state = {
    lang: "en",
    status: "ok",
    directWarning: true,
    settings: { direct_check: "warn", check_interval: 5, min_agree: 2 },
    apps: [],
  };
  panel.setS(state);
  pop.setS(state);
  const select = panel.settings().match(/<select data-sel="direct_check"[^>]*>(.*?)<\/select>/s);
  assert.ok(select);
  assert.match(select[1], /value="block"/);
  assert.match(select[1], /value="warn" selected/);
  assert.match(select[1], /value="off"/);
  assert.match(panel.globalBanners(), /outside the allowlist/);
  assert.match(pop.hero(), /Direct address outside allowlist/);

  const report = {
    proxy: "127.0.0.1:7890",
    v4: [{ ip: "64.137.54.87", country: "NL", allowed: true }],
    direct: [{ ip: "95.24.1.1", country: "RU", allowed: false }],
    v6off: true,
  };
  const directFinding = (directCheck) => panel.leakFindings({ ...report, directCheck })
    .find((finding) => finding[1] === "Programs without the proxy");
  assert.equal(directFinding("block")[0], "bad");
  assert.equal(directFinding("warn")[0], "warn");
  assert.equal(directFinding("off")[0], "info");
  assert.match(directFinding("off")[2], /turned off/);
});

test("panel and tray sources contain zero forbidden long or en dashes", () => {
  assert.equal(/[\u2014\u2013]/.test(appSrcFull), false, "app.js must not contain em/en dashes");
  assert.equal(/[\u2014\u2013]/.test(popSrcFull), false, "pop.js must not contain em/en dashes");
});

test("router trust is available only in the full panel for a confirmed router", () => {
  const panel = loadPanelVM();
  const state = { lang: "ru", netId: "router", trusted: [] };
  panel.setS({ ...state, canTrust: true });
  assert.match(panel.networks(), /id="trustBtn" data-router="router"/);
  for (const trustBlock of ["vpn_active", "geo_blocked", "unverified_ip"]) {
    panel.setS({ ...state, trusted: [{ id: "router", name: "home", current: false, suppressed: true }], canTrust: false, trustBlock, trustedSuppressed: "home" });
    const html = panel.networks();
    assert.doesNotMatch(html, /trustBtn|trust_vpn|trust_geo|trust_unverified|badge ok/);
    assert.match(html, /badge frozen/);
    assert.match(html, /обычные правила/);
  }
  assert.doesNotMatch(popSrcFull, /trust_network/);
  assert.doesNotMatch(appSrcFull, /data-op="trust_network"/);
});
