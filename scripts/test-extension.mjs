import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const mainSrc = fs.readFileSync(path.join(root, "extension/main.js"), "utf8");

test("main.js aborts an in-progress streaming fetch after response headers resolve", async () => {
  const listeners = new Map();
  let capturedSignal = null;
  let abortedCount = 0;

  const win = {
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatchMessage(data) {
      for (const fn of listeners.get("message") || []) {
        fn({ source: win, data });
      }
    },
    fetch(_input, init) {
      capturedSignal = init.signal;
      capturedSignal.addEventListener("abort", () => { abortedCount++; });
      const stream = new ReadableStream({
        start() {
          // Keep stream open indefinitely to simulate an active SSE AI reply.
        },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    },
    XMLHttpRequest: class { send() {} abort() {} addEventListener() {} },
    navigator: {},
    Request,
    AbortController,
    DOMException,
    TypeError,
    Promise,
    Set,
    Proxy,
    Reflect,
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; },
    clearTimeout,
  };
  const ctx = vm.createContext(win);
  vm.runInContext("window = globalThis;", ctx);
  win.dispatchMessage = (data) => {
    const src = vm.runInContext("window", ctx);
    for (const fn of listeners.get("message") || []) {
      fn({ source: src, data });
    }
  };
  vm.runInContext(mainSrc, ctx);

  const res = await win.fetch("https://claude.ai/api/completion", {});
  assert.ok(res.body, "response must have a streaming body");
  assert.equal(capturedSignal.aborted, false, "stream should not be aborted before pause");

  // Trigger pause AFTER fetch() resolved while body is still open.
  win.dispatchMessage({ source: "sator-gate-extension", pause: true });

  assert.equal(capturedSignal.aborted, true, "streaming response must be aborted on pause");
  assert.equal(abortedCount, 1, "abort listener must fire once");
});

test("main.js releases controller once response body is consumed", async () => {
  const listeners = new Map();
  let abortedCount = 0;

  const win = {
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatchMessage(data) {
      for (const fn of listeners.get("message") || []) {
        fn({ source: win, data });
      }
    },
    fetch(_input, init) {
      init.signal.addEventListener("abort", () => { abortedCount++; });
      return Promise.resolve(new Response("hello", { status: 200 }));
    },
    XMLHttpRequest: class { send() {} abort() {} addEventListener() {} },
    navigator: {},
    Request,
    AbortController,
    DOMException,
    TypeError,
    Promise,
    Set,
    Proxy,
    Reflect,
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; },
    clearTimeout,
  };
  const ctx = vm.createContext(win);
  vm.runInContext("window = globalThis;", ctx);
  win.dispatchMessage = (data) => {
    const src = vm.runInContext("window", ctx);
    for (const fn of listeners.get("message") || []) {
      fn({ source: src, data });
    }
  };
  vm.runInContext(mainSrc, ctx);

  const res = await win.fetch("https://claude.ai/api/ok", {});
  assert.equal(await res.text(), "hello");

  // Pausing after completion should not abort an already finished request,
  // and must reject any new fetch while paused.
  win.dispatchMessage({ source: "sator-gate-extension", pause: true });
  assert.equal(abortedCount, 0, "completed response controller must already be released");
  await assert.rejects(() => win.fetch("https://claude.ai/api/new", {}), /paused/);
});

test("bg.js retains DNR block rules across browser restart when desktop app is unreachable", async () => {
  const localStore = {};
  let dynamicRules = [
    { id: 1 },
    { id: 2 },
    { id: 3 },
  ];
  const ruleUpdates = [];
  let messageListener = null;

  globalThis.chrome = {
    storage: {
      local: {
        async get(keys) {
          if (typeof keys === "string") return { [keys]: localStore[keys] };
          if (Array.isArray(keys)) {
            const out = {};
            for (const k of keys) out[k] = localStore[k];
            return out;
          }
          return { ...localStore };
        },
        async set(obj) {
          Object.assign(localStore, obj);
        },
      },
      session: {
        // Empty session storage simulates fresh browser restart or extension reload.
        async get() { return {}; },
        async set() {},
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() { return dynamicRules; },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        ruleUpdates.push({ removeRuleIds, addRules });
        dynamicRules = dynamicRules.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
      },
    },
    action: {
      async setBadgeText() {},
      async setBadgeBackgroundColor() {},
      async setIcon() {},
    },
    runtime: {
      getURL: (p) => `chrome-extension://test/${p}`,
      onMessage: { addListener(fn) { messageListener = fn; } },
      onStartup: { addListener() {} },
      onInstalled: { addListener() {} },
    },
    alarms: {
      create() {},
      onAlarm: { addListener() {} },
    },
  };

  // Desktop app is offline / unreachable.
  globalThis.fetch = async () => { throw new Error("ECONNREFUSED"); };

  const bg = await import(`../extension/bg.js?restart=${Date.now()}`);
  const st = await bg.state();

  assert.equal(st.ok, false);
  assert.equal(st.pause, true, "must remain paused when DNR rules survived browser restart");
  assert.equal(st.lostApp, true);
  assert.ok(dynamicRules.length > 0, "DNR block rules must NOT be stripped when app is unreachable");

  // Explicit manual-unpause clears lastPause and removes rules.
  const manualReply = await new Promise((resolve) => {
    messageListener({ type: "manual-unpause" }, {}, resolve);
  });
  assert.equal(manualReply.pause, false, "manual-unpause must release local hold");
  assert.equal(dynamicRules.length, 0, "manual-unpause must clear DNR rules");
});

function createMainWin(fetchImpl) {
  const listeners = new Map();
  const timers = [];
  const win = {
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    fetch: fetchImpl,
    XMLHttpRequest: class { send() {} abort() {} addEventListener() {} },
    navigator: {},
    Request,
    Response,
    ReadableStream,
    TransformStream,
    Uint8Array,
    AbortController,
    DOMException,
    TypeError,
    Promise,
    Set,
    Proxy,
    Reflect,
    Symbol,
    Array,
    setTimeout(fn, ms) {
      const id = timers.length + 1;
      timers.push({ id, fn, ms, cleared: false });
      return id;
    },
    clearTimeout(id) {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    fireAllTimers() {
      for (const t of timers) {
        if (!t.cleared) t.fn();
      }
    },
  };
  const ctx = vm.createContext(win);
  vm.runInContext("window = globalThis;", ctx);
  win.dispatchMessage = (data) => {
    const src = vm.runInContext("window", ctx);
    for (const fn of listeners.get("message") || []) {
      fn({ source: src, data });
    }
  };
  vm.runInContext(mainSrc, ctx);
  return win;
}

test("main.js preserves BYOB read(view), releaseLock() + second getReader(), and long streams (>10m)", async () => {
  let abortedCount = 0;
  const win = createMainWin((_input, init) => {
    init.signal.addEventListener("abort", () => { abortedCount++; });
    const stream = new ReadableStream({
      type: "bytes",
      pull(controller) {
        controller.enqueue(new Uint8Array([7, 8, 9]));
      },
    });
    return Promise.resolve(new Response(stream, { status: 200 }));
  });

  // 1. BYOB read(view) must receive the view argument without throwing TypeError.
  const res = await win.fetch("https://claude.ai/api/byob", {});
  const byob = res.body.getReader({ mode: "byob" });
  const first = await byob.read(new Uint8Array(1));
  assert.equal(first.done, false);
  assert.equal(first.value[0], 7);

  // 2. releaseLock() must not prematurely drop controller or emit unhandled rejection.
  byob.releaseLock();
  const secondReader = res.body.getReader();
  const nextChunk = await secondReader.read();
  assert.equal(nextChunk.done, false);

  // 3. Simulated long stream (>10 minutes) must remain abortable on pause.
  win.fireAllTimers();
  win.dispatchMessage({ source: "sator-gate-extension", pause: true });
  assert.equal(abortedCount, 1, "long stream must still abort after 10+ minutes and reader lock handoff");
});

test("main.js tracks async iteration (for await), pipeThrough and tee until completion", async () => {
  let abortedIter = 0;
  let abortedPipe = 0;
  const win = createMainWin((input, init) => {
    if (String(input).includes("iter")) {
      init.signal.addEventListener("abort", () => { abortedIter++; });
      const stream = new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array([1]));
          c.enqueue(new Uint8Array([2]));
          c.close();
        },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    }
    init.signal.addEventListener("abort", () => { abortedPipe++; });
    const stream = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([10]));
      },
    });
    return Promise.resolve(new Response(stream, { status: 200 }));
  });

  // Consume via `for await` to completion: controller must be cleaned up so later pause does not abort it.
  const resIter = await win.fetch("https://claude.ai/api/iter", {});
  const seen = [];
  for await (const chunk of resIter.body) {
    seen.push(chunk[0]);
  }
  assert.deepEqual(seen, [1, 2]);

  // Open a stream consumed via pipeThrough that is still in-flight when pause arrives.
  const resPipe = await win.fetch("https://claude.ai/api/pipe", {});
  const piped = resPipe.body.pipeThrough(new TransformStream());
  const reader = piped.getReader();
  const first = await reader.read();
  assert.equal(first.value[0], 10);

  win.dispatchMessage({ source: "sator-gate-extension", pause: true });
  assert.equal(abortedIter, 0, "completed for-await stream must already be cleaned up before pause");
  assert.equal(abortedPipe, 1, "active pipeThrough stream must be aborted on pause");
});

test("bg.js aborts a hanging local fetch after timeout and keeps fail-closed pause", async () => {
  const localStore = { lastPause: true };
  let dynamicRules = [{ id: 1 }, { id: 2 }, { id: 3 }];
  let fetchSignal = null;

  globalThis.chrome = {
    storage: {
      local: {
        async get(k) { return typeof k === "string" ? { [k]: localStore[k] } : { ...localStore }; },
        async set(obj) { Object.assign(localStore, obj); },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() { return dynamicRules; },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        dynamicRules = dynamicRules.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
      },
    },
    action: {
      async setBadgeText() {},
      async setBadgeBackgroundColor() {},
      async setIcon() {},
    },
    runtime: {
      getURL: (p) => `chrome-extension://test/${p}`,
      onMessage: { addListener() {} },
      onStartup: { addListener() {} },
      onInstalled: { addListener() {} },
    },
    alarms: {
      create() {},
      onAlarm: { addListener() {} },
    },
  };

  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms) => origSetTimeout(fn, Math.min(ms, 20));
  try {
    globalThis.fetch = (_url, opts = {}) => new Promise((_resolve, reject) => {
      fetchSignal = opts.signal;
      if (opts.signal) {
        opts.signal.addEventListener("abort", () => reject(new DOMException("Timed out", "AbortError")), { once: true });
      }
    });

    const bg = await import(`../extension/bg.js?timeout=${Date.now()}`);
    const st = await bg.state();
    assert.ok(fetchSignal && fetchSignal.aborted, "fetch must be aborted by AbortController timeout");
    assert.equal(st.ok, false);
    assert.equal(st.pause, true, "fail-closed pause must hold when local fetch times out");
  } finally {
    globalThis.setTimeout = origSetTimeout;
  }
});

function createMiniDom() {
  class MiniNode {
    constructor(tag, ns = null) {
      this.tagName = String(tag || "").toUpperCase();
      this.namespaceURI = ns;
      this.className = "";
      this.id = "";
      this.type = "";
      this.hidden = false;
      this.textContent = "";
      this.style = { cssText: "" };
      this.attributes = new Map();
      this.children = [];
      this.parentNode = null;
      this.onclick = null;
      this._listeners = new Map();
      this._shadow = null;
      this._innerHTML = "";
    }
    get innerHTML() {
      return this._innerHTML;
    }
    set innerHTML(html) {
      this._innerHTML = String(html || "");
      this.children = [];
      for (const m of this._innerHTML.matchAll(/<([a-z0-9-]+)([^>]*)>/gi)) {
        const child = new MiniNode(m[1]);
        if (/\bchecked\b/i.test(m[2])) child.checked = true;
        this.appendChild(child);
      }
    }
    querySelector(sel) {
      const tag = String(sel || "").toUpperCase();
      return this.findAll((n) => n !== this && n.tagName === tag)[0] || null;
    }
    setAttribute(k, v) {
      const val = String(v);
      this.attributes.set(k, val);
      if (k === "class") this.className = val;
      if (k === "id") this.id = val;
    }
    getAttribute(k) {
      return this.attributes.get(k) ?? null;
    }
    appendChild(child) {
      const node = typeof child === "string" ? Object.assign(new MiniNode("#text"), { textContent: child }) : child;
      if (node.parentNode) node.parentNode.removeChild(node);
      node.parentNode = this;
      this.children.push(node);
      return node;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    }
    after(node) {
      if (!this.parentNode) return;
      if (node.parentNode) node.parentNode.removeChild(node);
      node.parentNode = this.parentNode;
      const idx = this.parentNode.children.indexOf(this);
      this.parentNode.children.splice(idx + 1, 0, node);
    }
    attachShadow(opts) {
      const sr = new MiniNode("#shadow-root");
      sr.mode = opts?.mode || "open";
      this._shadow = sr;
      return sr;
    }
    addEventListener(type, fn) {
      const list = this._listeners.get(type) || [];
      list.push(fn);
      this._listeners.set(type, list);
    }
    async click() {
      if (typeof this.onclick === "function") await this.onclick();
      for (const fn of this._listeners.get("click") || []) {
        await fn();
      }
    }
    findAll(pred, out = []) {
      if (pred(this)) out.push(this);
      for (const c of this.children) c.findAll?.(pred, out);
      return out;
    }
  }

  const byId = new Map();
  const body = new MiniNode("body");
  const documentElement = new MiniNode("html");
  documentElement.appendChild(body);

  const doc = {
    body,
    documentElement,
    createElement(tag) {
      return new MiniNode(tag);
    },
    createElementNS(ns, tag) {
      return new MiniNode(tag, ns);
    },
    registerId(id, tag = "div") {
      const el = new MiniNode(tag);
      el.id = id;
      byId.set(id, el);
      body.appendChild(el);
      return el;
    },
    getElementById(id) {
      return byId.get(id) || body.findAll((n) => n.id === id)[0] || null;
    },
  };

  return { doc, body, MiniNode };
}

test("blocked.js creates theme-safe override button without hardcoded white inline color on lostApp and sends manual-unpause", async () => {
  const blockedSrc = fs.readFileSync(path.join(root, "extension/blocked.js"), "utf8");
  const { doc, body } = createMiniDom();
  doc.body.className = "blocked";
  doc.registerId("top", "div");
  doc.registerId("t", "span");
  doc.registerId("b", "p");
  doc.registerId("u", "p");
  doc.registerId("why", "p");

  const sentMessages = [];
  let replacedUrl = null;
  let currentState = { ok: false, pause: true, lostApp: true, reason: "SATOR Gate unavailable" };

  const ctx = vm.createContext({
    navigator: { language: "ru-RU" },
    location: {
      hash: "#https%3A%2F%2Fclaude.ai%2Fnew",
      replace(url) { replacedUrl = url; },
    },
    document: doc,
    chrome: {
      runtime: {
        async sendMessage(msg) {
          sentMessages.push(msg);
          if (msg?.type === "state") return currentState;
          if (msg?.type === "manual-unpause") {
            currentState = { ok: false, pause: false, lostApp: false };
            return currentState;
          }
          return null;
        },
      },
    },
    setInterval: () => 1,
    clearInterval: () => {},
  });

  vm.runInContext(blockedSrc, ctx);
  await new Promise((r) => setTimeout(r, 10));

  const buttons = body.findAll((n) => n.tagName === "BUTTON");
  assert.equal(buttons.length, 1, "override button must be mounted when lostApp is true");
  const btn = buttons[0];
  assert.equal(btn.className, "override", "override button must use CSS class .override");
  assert.equal(btn.style.cssText, "", "override button must not set hardcoded inline colors");
  assert.ok(!/fff|255,\s*255,\s*255/i.test(JSON.stringify(btn.style)), "no white-on-white inline color allowed");
  assert.match(doc.getElementById("top").className, /gate-bad/, "gate mark switches state class on lostApp");

  await btn.click();
  assert.ok(sentMessages.some((m) => m?.type === "manual-unpause"), "clicking override button must send manual-unpause");
  assert.equal(replacedUrl, "https://claude.ai/new", "clicking override button must navigate back to target URL");
});

test("content.js mounts SATOR Shadow DOM cover on pause and manual-unpause button on lostApp clears pause + posts pause:false", async () => {
  const contentSrc = fs.readFileSync(path.join(root, "extension/content.js"), "utf8");
  const { doc, body } = createMiniDom();

  const sentMessages = [];
  const postedMessages = [];
  let intervalFn = null;
  let currentState = { ok: true, pause: true, siteEnabled: true, lostApp: false, reason: "Expected NL, got RU" };

  const win = {
    navigator: { language: "ru-RU" },
    document: doc,
    postMessage(data, targetOrigin) {
      postedMessages.push({ data, targetOrigin });
    },
    chrome: {
      runtime: {
        async sendMessage(msg) {
          sentMessages.push(msg);
          if (msg?.type === "state") return currentState;
          if (msg?.type === "manual-unpause") {
            currentState = { ok: false, pause: false, siteEnabled: true, lostApp: false };
            return currentState;
          }
          return null;
        },
      },
    },
    setInterval(fn) {
      intervalFn = fn;
      return 1;
    },
    clearInterval() {},
  };
  const ctx = vm.createContext(win);
  vm.runInContext("window = globalThis;", ctx);
  vm.runInContext(contentSrc, ctx);
  await new Promise((r) => setTimeout(r, 10));

  // 1. Paused state mounts <sator-gate-pause> with Shadow DOM, SATOR styles, pixel SVG gate, and hidden override button.
  let hosts = body.findAll((n) => n.tagName === "SATOR-GATE-PAUSE");
  assert.equal(hosts.length, 1, "Shadow DOM host must be attached while paused");
  const shadow = hosts[0]._shadow;
  assert.ok(shadow, "host must attach a shadow root");

  const styleEl = shadow.findAll((n) => n.tagName === "STYLE")[0];
  assert.ok(styleEl, "shadow root must contain a <style> sheet");
  assert.match(styleEl.textContent, /prefers-color-scheme:\s*dark/, "shadow CSS must support dark color scheme");
  assert.match(styleEl.textContent, /prefers-reduced-motion:\s*reduce/, "shadow CSS must respect prefers-reduced-motion");
  assert.ok(!/border-radius:\s*50%/i.test(styleEl.textContent), "SATOR design forbids round 50% status dots");

  const svgEl = shadow.findAll((n) => n.tagName === "SVG")[0];
  assert.ok(svgEl, "shadow card header must render pixel SVG gate mark");
  assert.equal(svgEl.getAttribute("viewBox"), "0 0 13 13");
  assert.equal(svgEl.getAttribute("shape-rendering"), "crispEdges");

  const btn = shadow.findAll((n) => n.tagName === "BUTTON")[0];
  assert.ok(btn, "override button element must exist in shadow card");
  assert.equal(btn.hidden, true, "override button must stay hidden while SATOR Gate app is reachable");
  assert.deepEqual({ ...postedMessages[0]?.data }, { source: "sator-gate-extension", pause: true });

  // 2. When desktop app is lost while paused, card switches to .lost and reveals manual-unpause button.
  currentState = { ok: false, pause: true, siteEnabled: true, lostApp: true, reason: "SATOR Gate unavailable" };
  await intervalFn();

  const cardEl = shadow.findAll((n) => /\bcard\b/.test(n.className))[0];
  assert.match(cardEl.className, /\blost\b/, "card must reflect lostApp state for grey gate doors");
  assert.equal(btn.hidden, false, "override button must become visible when lostApp is true");

  // 3. Clicking manual-unpause immediately removes the cover, posts pause:false, and sends manual-unpause.
  await btn.click();
  hosts = body.findAll((n) => n.tagName === "SATOR-GATE-PAUSE");
  assert.equal(hosts.length, 0, "cover must be removed after manual-unpause click");
  assert.ok(sentMessages.some((m) => m?.type === "manual-unpause"), "click must send manual-unpause to background");
  assert.deepEqual({ ...postedMessages.at(-1)?.data }, { source: "sator-gate-extension", pause: false });
});

test("popup.js updates gate state classes (gate-ok, gate-warn, gate-off) dynamically", async () => {
  const { doc } = createMiniDom();
  doc.body.className = "popup gate-off";
  for (const id of [
    "top", "state", "stateText", "ip", "stateNote", "manualUnpause", "ver",
    "sites", "extraNote", "addSite", "newSite", "rtcCheck", "rtcFix", "rtcResult", "hSites", "rtcAbout",
  ]) {
    doc.registerId(id, id === "manualUnpause" || id === "addSite" || id === "rtcCheck" || id === "rtcFix" ? "button" : "div");
  }

  let currentState = { ok: true, pause: false, ip: "185.1.2.3", country: { flag: "🇳🇱" }, version: "0.3.0" };
  let intervalFn = null;

  const origDoc = globalThis.document;
  const origNav = globalThis.navigator;
  const origSetInterval = globalThis.setInterval;
  try {
    Object.defineProperty(globalThis, "document", { value: doc, configurable: true, writable: true });
    Object.defineProperty(globalThis, "navigator", { value: { language: "ru-RU" }, configurable: true, writable: true });
    globalThis.setInterval = (fn) => { intervalFn = fn; return 1; };
    globalThis.chrome = {
      runtime: {
        async sendMessage(msg) {
          if (msg?.type === "state") return currentState;
          return null;
        },
      },
      storage: {
        local: {
          async get() { return { off: [], extra: [] }; },
          async set() {},
          async remove() {},
        },
      },
      privacy: {
        network: {
          webRTCIPHandlingPolicy: {
            async get() { return { value: "default" }; },
            async set() {},
            async clear() {},
          },
        },
      },
    };

    await import(`../extension/popup.js?gate=${Date.now()}`);
    await new Promise((r) => setTimeout(r, 15));
    assert.match(doc.getElementById("top").className, /\bgate-ok\b/, "ok && !pause must set gate-ok");

    currentState = { ok: true, pause: true, reason: "Wrong IP" };
    await intervalFn();
    assert.match(doc.getElementById("top").className, /\bgate-warn\b/, "pause must set gate-warn");

    currentState = { ok: true, pause: false, rulesError: "DNR error" };
    await intervalFn();
    assert.match(doc.getElementById("top").className, /\bgate-warn\b/, "rulesError must set gate-warn");

    currentState = { ok: false, pause: false, lostApp: false };
    await intervalFn();
    assert.match(doc.getElementById("top").className, /\bgate-off\b/, "!ok && !pause must set gate-off");
  } finally {
    globalThis.setInterval = origSetInterval;
    if (origDoc !== undefined) Object.defineProperty(globalThis, "document", { value: origDoc, configurable: true, writable: true });
    if (origNav !== undefined) Object.defineProperty(globalThis, "navigator", { value: origNav, configurable: true, writable: true });
  }
});

test("popup.html and blocked.html render inline 13x13 pixel gate SVG and extension strings have no forbidden dashes", () => {
  const extDir = path.join(root, "extension");
  const files = [
    ...fs.readdirSync(extDir).filter((f) => /\.(js|html|css|json)$/.test(f)).map((f) => path.join(extDir, f)),
    path.join(extDir, "_locales/ru/messages.json"),
    path.join(extDir, "_locales/en/messages.json"),
  ];

  for (const fullPath of files) {
    const file = path.relative(extDir, fullPath);
    const src = fs.readFileSync(fullPath, "utf8");
    assert.ok(!src.includes("\u2014"), `${file} must not contain em-dash`);
    assert.ok(!src.includes("\u2013"), `${file} must not contain en-dash`);

    if (file.endsWith(".html") || file.endsWith(".json")) {
      assert.ok(!src.includes(" - "), `${file} must not contain spaced hyphen (" - ")`);
    }
    if (file.endsWith(".js")) {
      // Extract double-quoted, single-quoted, and template string literals (excluding <style> CSS blocks).
      const literals = src.match(/(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/g) || [];
      for (const lit of literals) {
        if (lit.includes(":host") && lit.includes("@media")) continue;
        assert.ok(!lit.includes(" - "), `${file} user string literal must not contain spaced hyphen (" - "): ${lit}`);
      }
    }
  }

  for (const htmlFile of ["popup.html", "blocked.html"]) {
    const html = fs.readFileSync(path.join(extDir, htmlFile), "utf8");
    assert.ok(!/<div class="top[^"]*"><img\b/i.test(html), `${htmlFile} header must not use static <img> icon`);
    assert.match(html, /<svg[^>]*viewBox="0 0 13 13"/, `${htmlFile} header must inline 13x13 pixel gate SVG`);
    assert.match(html, /fill="var\(--brand\)"/, `${htmlFile} gate frame must use var(--brand)`);
    assert.match(html, /fill="var\(--doors\)"/, `${htmlFile} gate doors must use var(--doors)`);
  }
});
