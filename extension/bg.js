// SATOR Gate Chrome Extension. Copyright (C) 2026 SATOR (https://github.com/Sator9189), GPL-3.0.
// Asks the SATOR Gate desktop app whether the VPN/IP is right, and pauses AI sites
// when it isn't. Fail-closed across browser restarts and extension reloads:
// persisted pause state lives in chrome.storage.local AND existing DNR rules are
// respected whenever the desktop app is unreachable, until fresh confirmation or
// explicit user manual-unpause.
import { DEFAULT_SITES, enabledSites } from "./sites.js";

const GATE_URL = "http://127.0.0.1:47843/ext/v1/state";
const FETCH_TIMEOUT_MS = 4000;
const RULE_IDS = [1, 2, 3, 4];
let cache = { at: 0, state: null };
let applied = null;
let inflight = null;
let fastPollTimer = null;

function scheduleFastPoll(active) {
  if (fastPollTimer) {
    clearTimeout(fastPollTimer);
    fastPollTimer = null;
  }
  if (!active || typeof chrome === "undefined" || !chrome.runtime?.id) return;
  fastPollTimer = setTimeout(() => {
    fastPollTimer = null;
    if (typeof chrome === "undefined" || !chrome.declarativeNetRequest) return;
    cache.at = 0;
    state().catch(() => {});
  }, 2000);
  if (typeof fastPollTimer?.unref === "function") fastPollTimer.unref();
}

async function hasActiveBlockRules() {
  try {
    const rules = await chrome.declarativeNetRequest.getDynamicRules();
    return Array.isArray(rules) && rules.some((r) => RULE_IDS.includes(r.id));
  } catch {
    return false;
  }
}

async function getLastPause() {
  let stored = false;
  try {
    const res = await chrome.storage.local.get("lastPause");
    stored = !!res.lastPause;
  } catch {
    stored = false;
  }
  if (stored) return true;
  // Recover fail-closed state even if storage was cleared while DNR rules survived reload.
  return await hasActiveBlockRules();
}

async function setLastPause(val) {
  try {
    await chrome.storage.local.set({ lastPause: !!val });
  } catch {
    /* ignore */
  }
}

function validStatePayload(j) {
  return !!(j && typeof j === "object" && j.app === "SATOR Gate" && typeof j.pause === "boolean");
}

async function fetchState() {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    const r = await fetch(GATE_URL, { cache: "no-store", signal: ac.signal });
    if (!r.ok) throw new Error(r.statusText);
    const j = await r.json();
    if (!validStatePayload(j)) {
      const held = await getLastPause();
      return { ok: false, conflict: true, pause: held, lostApp: held, reason: held ? "SATOR Gate port conflict" : "" };
    }
    await setLastPause(j.pause);
    return { ok: true, ...j, lostApp: false };
  } catch {
    const held = await getLastPause();
    return { ok: false, pause: held, lostApp: held, reason: held ? "SATOR Gate unavailable" : "" };
  } finally {
    clearTimeout(tid);
  }
}

function hostMatches(hostname, sites) {
  const h = (hostname || "").toLowerCase();
  if (!h) return false;
  return sites.some((d) => h === d || h.endsWith("." + d));
}

export async function state() {
  if (Date.now() - cache.at < 700 && cache.state) return cache.state;
  if (!inflight) {
    inflight = (async () => {
      try {
        const s = await fetchState();
        const rulesError = await apply(s);
        const full = rulesError ? { ...s, rulesError } : s;
        cache = { at: Date.now(), state: full };
        return full;
      } finally {
        inflight = null;
      }
    })();
  }
  return inflight;
}

async function apply(s) {
  const pause = !!s.pause;
  const sites = await enabledSites();
  const key = pause + "|" + sites.join(",");
  let rulesError = "";
  if (key !== applied) {
    // Never strip existing DNR rules while the desktop app is unreachable unless
    // the user explicitly clicked manual-unpause (which resets lastPause and clears rules).
    if (!s.ok && !pause && (await hasActiveBlockRules())) {
      applied = null;
      return "";
    }
    const addRules = [];
    if (pause && sites.length) {
      const blocked = chrome.runtime.getURL("blocked.html");
      const builtin = sites.filter((d) => DEFAULT_SITES.includes(d));
      const extra = sites.filter((d) => !DEFAULT_SITES.includes(d));
      if (builtin.length) {
        addRules.push({
          id: 1, priority: 3,
          action: { type: "redirect", redirect: { regexSubstitution: blocked + "#\\0" } },
          condition: { regexFilter: "^https?://.*", requestDomains: builtin, resourceTypes: ["main_frame"] },
        });
      }
      if (extra.length) {
        // Custom user domains may not have host permissions for redirect; block main_frame directly.
        addRules.push({
          id: 4, priority: 3,
          action: { type: "block" },
          condition: { requestDomains: extra, resourceTypes: ["main_frame"] },
        });
      }
      addRules.push(
        { id: 2, priority: 2, action: { type: "block" }, condition: { requestDomains: sites, excludedResourceTypes: ["main_frame"] } },
        { id: 3, priority: 1, action: { type: "block" }, condition: { initiatorDomains: sites, excludedResourceTypes: ["main_frame"] } },
      );
    }
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: RULE_IDS, addRules });
      applied = key;
    } catch (e) {
      rulesError = e?.message || "updateDynamicRules failed";
      console.warn("SATOR Gate: rules", rulesError);
    }
  }
  const badge = rulesError ? ["!", "#DC2626"] : !s.ok ? (s.pause ? ["II", "#DC2626"] : ["!", "#8B93A1"]) : s.pause ? ["II", "#F5A524"] : ["", "#22C55E"];
  await chrome.action.setBadgeText({ text: badge[0] }).catch(() => {});
  await chrome.action.setBadgeBackgroundColor({ color: badge[1] }).catch(() => {});
  await chrome.action.setIcon({ path: s.ok ? { 16: "icons/icon16.png", 32: "icons/icon32.png" } : { 16: "icons/off16.png", 32: "icons/off32.png" } }).catch(() => {});
  scheduleFastPoll(pause);
  return rulesError;
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg?.type === "state") {
    (async () => {
      const [s, sites] = await Promise.all([state(), enabledSites()]);
      let siteEnabled = true;
      if (sender?.tab?.url && /^https?:\/\//.test(sender.tab.url)) {
        try {
          siteEnabled = hostMatches(new URL(sender.tab.url).hostname, sites);
        } catch {
          siteEnabled = true;
        }
      }
      reply({ ...s, siteEnabled });
    })();
    return true;
  }
  if (msg?.type === "sites-changed") {
    applied = null;
    cache.at = 0;
    state().then(reply);
    return true;
  }
  if (msg?.type === "manual-unpause") {
    (async () => {
      await setLastPause(false);
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: RULE_IDS, addRules: [] }).catch(() => {});
      applied = null;
      cache.at = 0;
      const s = await state();
      reply(s);
    })();
    return true;
  }
});

chrome.alarms.create("poll", { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener(() => state());
chrome.runtime.onStartup.addListener(() => state());
chrome.runtime.onInstalled.addListener(() => state());
