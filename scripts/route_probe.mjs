// What the console's hash route actually does in a real browser.
//
// The console reads one route out of location.hash on boot and nothing in the page writes
// one back, so the only way to know a link works is to open the link. Two traps sit in that
// sentence and this file defeats both:
//
//   1. Navigating from a page to the same page with a different fragment is a same-document
//      navigation. The document never reloads, the route is never read, and an assertion
//      against the old page's state passes while nothing was tested. So every case here
//      goes to about:blank first, and every case reports whether the document was really
//      replaced: a sentinel is set on the window before the navigation, and a fresh
//      document is one where it is gone. The control case at the end does the same thing
//      without about:blank and shows the sentinel surviving, which is the trap.
//
//   2. A route can parse without throwing and still be ignored. So each case reports the
//      state a reader would see - which capture is open, which tab is active, which row is
//      selected - and the judge in scripts/check_route.py decides against the corpus.
//
//   PORT=9333 BASE=http://127.0.0.1:8123 ROUTES='[{"name":"bare","fragment":"#/console/x"}]' \
//     node scripts/route_probe.mjs
const PORT = process.env.PORT || "9333";
const BASE = process.env.BASE || "http://127.0.0.1:8000/";
const ROUTES = JSON.parse(process.env.ROUTES || "[]");
// Two waits, not one. The page booting is the browser's business and gets the generous
// budget; the route applying once the page is up is a few hundred milliseconds of script, so
// a link that has not opened its capture by then is a link the console ignored. The single
// 12 s wait this replaces could not tell those apart: a planted route fault spent the full
// budget on every routed case, which is why the guard had no case in the harness.
const BOOT_TRIES = Number(process.env.BOOT_TRIES || 120);
const ROUTE_TRIES = Number(process.env.ROUTE_TRIES || 30);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
      if (m.method && listeners.has(m.method)) listeners.get(m.method).forEach((fn) => fn(m.params));
    };
    ws.onerror = () => reject(new Error("could not attach to the browser"));
    ws.onopen = () => resolve({
      send(method, params) {
        const mid = ++id;
        return new Promise((res) => { pending.set(mid, res); ws.send(JSON.stringify({ id: mid, method, params })); });
      },
      on(method, fn) {
        if (!listeners.has(method)) listeners.set(method, []);
        listeners.get(method).push(fn);
      },
      close() { ws.close(); },
    });
  });
}

// The state a reader can see. Every field is read out of the rendered document, not out of
// the module's internals: a route that is parsed into the right variable and never drawn is
// the same fault as one that is never parsed.
const SNAPSHOT = `(function(){
  var head = document.querySelector('#detail .detail-head');
  var active = document.querySelectorAll('#tabs button.active');
  var sel = document.querySelector('#table-wrap tbody tr.sel');
  var wrap = document.querySelector('#table-wrap');
  var fileEl = head ? head.querySelector('.file') : null;
  var h2 = head ? head.querySelector('h2') : null;
  return {
    hash: location.hash,
    fresh: typeof window.__routeSentinel === "undefined",
    captureOpen: !!head,
    file: fileEl ? (fileEl.textContent || "").trim() : "",
    title: h2 ? (h2.textContent || "").trim() : "",
    empty: !!document.querySelector('#empty'),
    tab: active.length === 1 ? active[0].dataset.tab : null,
    tabsActive: active.length,
    selected: sel ? sel.dataset.i : null,
    selectedCount: document.querySelectorAll('#table-wrap tbody tr.sel').length,
    rows: document.querySelectorAll('#table-wrap tbody tr').length,
    corpus: document.querySelectorAll('#corpus .stat').length,
    timingChip: !!document.querySelector('.chip[title^="measured in this tab"], .chip[title^="measured on this capture"]'),
    tableText: wrap ? (wrap.textContent || "").trim().slice(0, 120) : "",
    // What the selection looks like, not just that the class is on the row: a selected row
    // that renders at 1.07:1 against the page is a selection a reader cannot see.
    selBg: sel ? getComputedStyle(sel).backgroundColor : null,
    plainBg: (function(){
      var plain = [].slice.call(document.querySelectorAll('#table-wrap tbody tr')).filter(function(t){ return !t.classList.contains('sel'); })[0];
      return plain ? getComputedStyle(plain).backgroundColor : null;
    })(),
    selBar: sel && sel.querySelector('td') ? getComputedStyle(sel.querySelector('td')).boxShadow : null,
    // How much of the panel the selection produced is actually on screen, in pixels and as
    // a fraction, plus where its top edge sits.
    panelTop: (function(){ var p = document.querySelector('#detail-panel'); return p && p.getBoundingClientRect().height ? Math.round(p.getBoundingClientRect().top) : null; })(),
    panelHeight: (function(){ var p = document.querySelector('#detail-panel'); return p ? Math.round(p.getBoundingClientRect().height) : null; })(),
    panelVisiblePx: (function(){
      var p = document.querySelector('#detail-panel');
      if (!p) return null;
      var r = p.getBoundingClientRect();
      if (!r.height) return null;
      return Math.round(Math.max(0, Math.min(r.bottom, innerHeight) - Math.max(r.top, 0)));
    })(),
    viewportH: innerHeight
  };
})()`;

// Tab creation is the call this box has been seen to stall on (docs/DEVELOPMENT.md): a
// headless Chrome with --remote-debugging-port that never answers PUT /json/new. An
// unbounded fetch there hangs the whole sweep, so each attempt is cut off and the caller
// is told the browser stalled instead of being left waiting.
async function newTab(attempts = 3, timeoutMs = 20000) {
  let last = "";
  for (let i = 1; i <= attempts; i++) {
    const control = new AbortController();
    const timer = setTimeout(() => control.abort(), timeoutMs);
    try {
      const res = await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent("about:blank"),
                              { method: "PUT", signal: control.signal });
      if (!res.ok) { last = "HTTP " + res.status; }
      else return await res.json();
    } catch (e) {
      last = e.name === "AbortError" ? "no answer in " + timeoutMs + "ms" : e.message;
    } finally {
      clearTimeout(timer);
    }
    await sleep(500);
  }
  process.stderr.write("ROUTE PROBE STALLED: PUT /json/new never answered after " + attempts +
                       " attempts (" + last + ")\n");
  process.exit(3);
}

async function main() {
  const tab = await newTab();
  const cdp = await connect(tab.webSocketDebuggerUrl);
  await cdp.send("Page.enable", {});
  await cdp.send("Runtime.enable", {});
  await cdp.send("Log.enable", {});
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: Number(process.env.WIDTH || "1440"), height: Number(process.env.HEIGHT || "1000"),
    deviceScaleFactor: 1, mobile: false });

  // Page faults, collected per case: an uncaught exception, or anything the page itself
  // logged as an error. Network noise is excluded - a missing favicon is not a route fault,
  // and scripts/check_assets.py owns that question.
  let faults = [];
  cdp.on("Runtime.exceptionThrown", (p) => {
    const d = (p && p.exceptionDetails) || {};
    faults.push("uncaught: " + ((d.exception && (d.exception.description || d.exception.value)) || d.text || "unknown"));
  });
  cdp.on("Log.entryAdded", (p) => {
    const e = (p && p.entry) || {};
    if (e.source === "javascript" && e.level === "error") faults.push("console.error: " + (e.text || ""));
  });

  const ev = async (expression) => {
    const r = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    const details = r.result && r.result.exceptionDetails;
    if (details) throw new Error("page evaluation failed: " + ((details.exception || {}).description || details.text || ""));
    return r.result && r.result.result ? r.result.result.value : null;
  };

  const snapshot = () => ev(SNAPSHOT);

  const waitFor = async (predicate, tries = BOOT_TRIES, gap = 100) => {
    for (let i = 0; i < tries; i++) {
      if (await ev(predicate)) return true;
      await sleep(gap);
    }
    return false;
  };

  // How long a wait actually took, so the guard can check its own patience against the
  // measurement instead of trusting a number in this file.
  const timed = async (fn) => {
    const started = Date.now();
    const ok = await fn();
    return { ok, ms: Date.now() - started };
  };

  const out = { base: BASE, cases: [], control: null };

  for (const route of ROUTES) {
    const url = BASE + (route.fragment || "");
    faults = [];
    // about:blank first, always. The sentinel is set on about:blank's window, so it can
    // only be missing from the next document if the browser really replaced the document.
    await cdp.send("Page.navigate", { url: "about:blank" });
    await sleep(150);
    await ev("window.__routeSentinel = 1; true");
    await cdp.send("Page.navigate", { url });
    // The boot is the browser's: the corpus strip and a complete document, with the generous
    // budget. The route is the page's own script on top of that, with the short one.
    const boot = await timed(() => waitFor(
      "document.querySelectorAll('#corpus .stat').length >= 4 && document.readyState === 'complete'"));
    let route_wait = { ok: true, ms: 0 };
    if (boot.ok && route.expect_capture) {
      route_wait = await timed(() => waitFor("!!document.querySelector('#detail .detail-head')",
                                             ROUTE_TRIES));
    }
    const ready = boot.ok && route_wait.ok;
    await sleep(400);   // the route is applied after the capture's fetch resolves
    const snap = await snapshot();
    out.cases.push(Object.assign({ name: route.name, fragment: route.fragment, url, ready,
                                   boot_ms: boot.ms, route_ms: route_wait.ms,
                                   faults: faults.slice() }, snap));
    if (!ready) {
      // A routed link that never opened its capture means the console is not reading routes
      // at all, and the routed cases that follow would each spend the same wait to say the
      // same thing. Stopped here and reported, not skipped quietly.
      out.stopped_after = route.name;
      break;
    }
  }

  // The trap, measured rather than asserted in a comment: the same fragment change without
  // about:blank leaves the document in place, so a guard written that way is checking the
  // page it already had.
  const first = out.cases[0];
  if (first) {
    faults = [];
    const before = await snapshot();
    await ev("window.__routeSentinel = 1; true");
    const other = first.fragment === "#/" ? "#/console/" : "#/";
    await cdp.send("Page.navigate", { url: BASE + other });
    await sleep(600);
    const after = await snapshot();
    out.control = {
      note: "the same page with a different fragment, no about:blank: same-document navigation",
      sentinel_survived: after.fresh === false,
      tab_before: before.tab, tab_after: after.tab,
      hash_after: after.hash,
      route_reapplied: before.tab !== after.tab,
      faults: faults.slice(),
    };
  }

  cdp.close();
  return JSON.stringify(out);
}

main()
  .then((json) => { process.stdout.write(json, () => process.exit(0)); })
  .catch((e) => { process.stderr.write("ROUTE PROBE FAILED: " + e.message + "\n"); process.exit(1); });
