// Reads what the built console actually renders, over Chrome's own protocol.
//
// The declared-infrastructure annotation is a promise about a surface: the same
// finding, loaded twice, must show the same numbers with a note added. That is only
// checkable against rendered pixels-to-DOM, so this drives a real browser and hands
// back what the page produced. No library: Node's built-in WebSocket, Chrome's CDP.
//
//   PORT=9333 BASE=http://127.0.0.1:8812 ROWS=0,1,2 CAPS=plain-demo,declared-demo \
//     node scripts/console_probe.mjs > probe.json
const PORT = process.env.PORT || "9333";
const BASE = process.env.BASE || "http://127.0.0.1:8812";
// The old defaults named captures the demo no longer carries (plain-demo, declared-demo), so a
// run with no CAPS measured nothing and said rendered:false rather than erroring. Default to the
// capture the recorded drive used; override with CAPS.
const CAPS = (process.env.CAPS || "dns-tunnel-iodine").split(",");
const ROWS = (process.env.ROWS || "0").split(",").map(Number);
const TAB = process.env.TAB || "beacons";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let id = 0;
    const pending = new Map();
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    };
    ws.onerror = () => reject(new Error("could not attach to the browser"));
    ws.onopen = () => resolve({
      send(method, params) {
        const mid = ++id;
        return new Promise((res) => { pending.set(mid, res); ws.send(JSON.stringify({ id: mid, method, params })); });
      },
      close() { ws.close(); },
    });
  });
}

async function main() {
  const res = await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent("about:blank"), { method: "PUT" });
  if (!res.ok) throw new Error("new tab: HTTP " + res.status);
  const tab = await res.json();
  const cdp = await connect(tab.webSocketDebuggerUrl);
  await cdp.send("Page.enable", {});
  await cdp.send("Runtime.enable", {});

  const ev = async (expression) => {
    const r = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.result && r.result.exceptionDetails) {
      throw new Error("page evaluation failed: " + (r.result.exceptionDetails.exception || {}).description);
    }
    return r.result && r.result.result ? r.result.result.value : null;
  };
  const text = (sel) => ev("(document.querySelector(" + JSON.stringify(sel) + ")||{innerText:''}).innerText");

  const READY = "(function(){var t=document.querySelector('#table-wrap');"
    + "var p=document.querySelector('#detail-panel');"
    + "return !!(t&&t.querySelector('tbody tr')&&p&&p.innerText.trim().length>0);})()";
  const waitFor = async (ms) => {
    for (let i = 0; i < Math.ceil(ms / 120); i++) {
      if (await ev(READY)) return true;
      await sleep(120);
    }
    return false;
  };
  // The console stopped opening a capture from the URL on its own: the route it takes is
  // #/<anything>/<capture>/<tab>/<row> and that still parses, but the page now lands on its empty
  // state and waits for a visitor to press "Load sample capture". Measured 2027-01-02: the URL
  // opened the shell (title, hero numbers, "engine idle") and never a table, and the old probe
  // reported rendered:false with no reason. So the same capture is opened the way a visitor opens
  // it - the page's own button - and the readiness condition is unchanged.
  const open = async (url, label) => {
    await cdp.send("Page.navigate", { url: "about:blank" });
    await sleep(120);
    await cdp.send("Page.navigate", { url });
    if (await waitFor(20000)) return true;
    const pressed = await ev("(function(){var b=Array.from(document.querySelectorAll('button'))"
      + ".find(function(x){return /load sample capture/i.test(x.textContent||'');});"
      + "if(!b) return false; b.click(); return true;})()");
    if (!pressed) {
      throw new Error("console did not open " + label + " from the URL and this page has no "
        + "'Load sample capture' button to open it with: waited 20s for #table-wrap tbody tr and "
        + "#detail-panel at " + url);
    }
    if (await waitFor(60000)) return true;
    throw new Error("console did not render " + label + " within 60s of pressing 'Load sample "
      + "capture': waited for #table-wrap tbody tr and #detail-panel at " + url);
  };

  const SHOT = process.env.SHOT || "";
  const fs = await import("node:fs");
  if (SHOT) {
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1700, deviceScaleFactor: 1, mobile: false });
  }

  const out = { base: BASE, tab: TAB, rows: ROWS, captures: {} };
  for (const cap of CAPS) {
    out.captures[cap] = {};
    for (const i of ROWS) {
      const url = BASE + "/index.html#/console/" + cap + "/" + TAB + "/" + i;
      const rendered = await open(url, cap);
      if (SHOT && i === ROWS[0]) {
        if (process.env.SCROLL) {
          await ev("(function(){var el=document.querySelector(" + JSON.stringify(process.env.SCROLL) + ");if(el)el.scrollIntoView({block:'center'});return true;})()");
          await sleep(250);
        }
        const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
        if (shot.result && shot.result.data) {
          fs.writeFileSync(SHOT + "-" + cap + ".png", Buffer.from(shot.result.data, "base64"));
        }
      }
      out.captures[cap][i] = {
        rendered,
        head: await text("#detail .detail-head"),
        counts: await text("#detail .chips"),
        table: await text("#table-wrap"),
        panel: await text("#detail-panel"),
        order: await ev("Array.from(document.querySelectorAll('#table-wrap tbody tr')).map(function(tr){return tr.innerText.replace(/\\s+/g,' ').trim();})"),
        annotation: await text("#detail-panel .declared"),
        chips: await ev("document.querySelectorAll('#table-wrap tbody .declared-chip').length"),
      };
    }
  }
  cdp.close();
  return JSON.stringify(out);
}

// Write first, exit in the write callback: process.exit() during a pipe write truncates
// the JSON, and a truncated result reads as a probe failure rather than a page fault.
main()
  .then((json) => { process.stdout.write(json, () => process.exit(0)); })
  .catch((e) => { process.stderr.write("PROBE FAILED: " + e.message + "\n"); process.exit(1); });
