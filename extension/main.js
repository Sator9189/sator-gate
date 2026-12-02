// Runs inside the AI site's own page (world: MAIN). Network rules stop new
// requests, but a reply already streaming or an open WebSocket would go on:
// this keeps track of them and cuts them when the tab pauses. While paused, new
// fetch / XHR / WebSocket / EventSource calls fail at once.
(() => {
  if (window.__satorGatePause) return;
  let paused = false;
  const controllers = new Set(); // AbortControllers of fetches
  const sockets = new Set(); // WebSockets and EventSources
  const xhrs = new Set();
  window.__satorGatePause = true;

  const oFetch = window.fetch;
  const wrapStream = (body, cleanup) => {
    if (!body || body.__satorGateTracked) return body;
    try { body.__satorGateTracked = true; } catch {}
    try {
      if (typeof body.getReader === "function") {
        const origGetReader = body.getReader.bind(body);
        body.getReader = (...a) => {
          const reader = origGetReader(...a);
          try {
            if (reader && typeof reader.read === "function") {
              const origRead = reader.read.bind(reader);
              reader.read = (...ra) => origRead(...ra).then(
                (chunk) => { if (chunk && chunk.done) cleanup(); return chunk; },
                (err) => { cleanup(); throw err; },
              );
            }
            if (reader && typeof reader.cancel === "function") {
              const origCancel = reader.cancel.bind(reader);
              reader.cancel = (...ca) => origCancel(...ca).finally(cleanup);
            }
          } catch {}
          return reader;
        };
      }
      if (typeof body.cancel === "function") {
        const origCancel = body.cancel.bind(body);
        body.cancel = (...a) => origCancel(...a).finally(cleanup);
      }
      if (typeof body.pipeTo === "function") {
        const origPipeTo = body.pipeTo.bind(body);
        body.pipeTo = (...a) => origPipeTo(...a).finally(cleanup);
      }
      if (typeof body.pipeThrough === "function") {
        const origPipeThrough = body.pipeThrough.bind(body);
        body.pipeThrough = (...a) => wrapStream(origPipeThrough(...a), cleanup);
      }
      if (typeof body.tee === "function") {
        const origTee = body.tee.bind(body);
        body.tee = (...a) => {
          const pair = origTee(...a);
          if (!Array.isArray(pair) || pair.length !== 2) return pair;
          let left = 2;
          const branchDone = () => { if (--left <= 0) cleanup(); };
          let d0 = false, d1 = false;
          wrapStream(pair[0], () => { if (!d0) { d0 = true; branchDone(); } });
          wrapStream(pair[1], () => { if (!d1) { d1 = true; branchDone(); } });
          return pair;
        };
      }
      if (typeof Symbol !== "undefined" && Symbol.asyncIterator && typeof body[Symbol.asyncIterator] === "function") {
        const origIter = body[Symbol.asyncIterator].bind(body);
        const wrapIter = (...a) => {
          const it = origIter(...a);
          if (!it || typeof it.next !== "function") return it;
          const origNext = it.next.bind(it);
          it.next = (...na) => origNext(...na).then(
            (res) => { if (res && res.done) cleanup(); return res; },
            (err) => { cleanup(); throw err; },
          );
          if (typeof it.return === "function") {
            const origReturn = it.return.bind(it);
            it.return = (...ra) => origReturn(...ra).finally(cleanup);
          }
          if (typeof it.throw === "function") {
            const origThrow = it.throw.bind(it);
            it.throw = (...ta) => origThrow(...ta).finally(cleanup);
          }
          return it;
        };
        body[Symbol.asyncIterator] = wrapIter;
        if (typeof body.values === "function") {
          body.values = wrapIter;
        }
      }
    } catch {}
    return body;
  };

  const trackResponse = (res, cleanup) => {
    if (!res || !res.body || res.status === 204 || res.status === 304) {
      cleanup();
      return;
    }
    // Wrap body consumption methods so streaming SSE/fetch responses stay abortable
    // until the stream actually ends, cancels or errors.
    for (const m of ["text", "json", "arrayBuffer", "blob", "bytes", "formData"]) {
      try {
        if (typeof res[m] === "function") {
          const orig = res[m].bind(res);
          res[m] = (...a) => orig(...a).finally(cleanup);
        }
      } catch {}
    }
    wrapStream(res.body, cleanup);
  };

  window.fetch = function (input, init) {
    if (paused) return Promise.reject(new TypeError("SATOR Gate: paused, the VPN is off"));
    const ac = new AbortController();
    const sig = (init && init.signal) || (input instanceof Request ? input.signal : null);
    if (sig) {
      if (sig.aborted) ac.abort(sig.reason);
      else sig.addEventListener("abort", () => ac.abort(sig.reason), { once: true });
    }
    if (controllers.size >= 200) {
      const oldest = controllers.values().next().value;
      if (oldest) {
        controllers.delete(oldest);
        try { oldest.abort(new DOMException("SATOR Gate: controller limit exceeded", "AbortError")); } catch {}
      }
    }
    controllers.add(ac);
    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      controllers.delete(ac);
    };
    ac.signal.addEventListener("abort", cleanup, { once: true });
    const p = oFetch.call(this, input, { ...(init || {}), signal: ac.signal });
    return p.then(
      (res) => {
        trackResponse(res, cleanup);
        return res;
      },
      (err) => {
        cleanup();
        throw err;
      },
    );
  };

  const track = (Orig) =>
    new Proxy(Orig, {
      construct(target, args, nt) {
        const s = Reflect.construct(target, args, nt);
        if (paused) {
          s.close();
        } else {
          sockets.add(s);
          s.addEventListener("close", () => sockets.delete(s));
          s.addEventListener("error", () => sockets.delete(s));
        }
        return s;
      },
    });
  if (window.WebSocket) window.WebSocket = track(window.WebSocket);
  if (window.EventSource) window.EventSource = track(window.EventSource);

  const oSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (...args) {
    if (paused) {
      this.abort();
      return;
    }
    xhrs.add(this);
    this.addEventListener("loadend", () => xhrs.delete(this));
    return oSend.apply(this, args);
  };

  if (navigator.sendBeacon) {
    const oBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = (...args) => (paused ? false : oBeacon(...args));
  }

  window.addEventListener("message", (e) => {
    if (e.source !== window || !e.data || e.data.source !== "sator-gate-extension") return;
    const was = paused;
    paused = !!e.data.pause;
    if (paused && !was) {
      controllers.forEach((c) => c.abort(new DOMException("SATOR Gate: paused, the VPN is off", "AbortError")));
      controllers.clear();
      sockets.forEach((s) => s.close());
      sockets.clear();
      xhrs.forEach((x) => x.abort());
      xhrs.clear();
    }
  });
})();
