// The declarations file input, driven the way a person drives it - a manual probe.
//
// Run it by hand:
//   python3 -m http.server 8160 --directory docs &
//   google-chrome --headless=new --no-sandbox --remote-debugging-port=9495 about:blank &
//   PORT=9495 BASE=http://127.0.0.1:8160/demo/index.html \
//     GOOD=/tmp/my-decls.json BAD=/tmp/bad-decls.json node scripts/console_decl_file.mjs
//
// It is not part of the sweep: wired into check_declared_console.py it hung in two runs out
// of three here, because Chrome in this environment sometimes stalls at tab creation, and a
// guard that has never passed automatically is not a guard. docs/DEVELOPMENT.md records the
// stall once, with the numbers, so the next lane does not rediscover it.
//
// What it measured, 2026-12-30, against the built console on the sample capture:
//   a real file      "1 finding(s) flagged, 1 of them on infrastructure you declared
//                    (my-decls.json)", the note, the chip, and the score list unchanged
//   an entry naming neither host nor destination
//                    "declarations file: entry 1 needs a host, a destination, or both",
//                    and the declarations already loaded stay in place
//   a .txt file      "declarations file: not JSON: Unexpected token 'h', \"this is not\"...
//                    is not valid JSON", previous declarations kept
//   a 1.4 MB file with 20,001 entries, the matching one last
//                    loaded in under a second, "20001 declaration(s) from large.json",
//                    the note rendered, and no score moved
//
// DOM.setFileInputFiles is the same path the file picker takes, so this proves the control
// a real operator uses rather than the button next to it: a valid file must produce the
// CLI's sentence, the note and the chip, and a malformed file must be refused while the
// declarations already loaded stay in place.
//
//   PORT=9333 BASE=http://127.0.0.1:8123 GOOD=/tmp/good.json BAD=/tmp/bad.json \
//     node scripts/console_decl_file.mjs
const PORT = process.env.PORT || "9333";
const BASE = process.env.BASE || "http://127.0.0.1:8000";
const GOOD = process.env.GOOD;
const BAD = process.env.BAD;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const tab = await (await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent("about:blank"), { method: "PUT" })).json();
const ws = new WebSocket(tab.webSocketDebuggerUrl);
let id = 0; const pending = new Map();
ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } };
await new Promise((r) => { ws.onopen = r; });
const send = (m, p) => { const i = ++id; return new Promise((r) => { pending.set(i, r); ws.send(JSON.stringify({ id: i, method: m, params: p })); }); };
const ev = async (e) => {
  const r = await send("Runtime.evaluate", { expression: e, returnByValue: true, awaitPromise: true });
  if (r.result && r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails.exception || {}));
  return r.result && r.result.result ? r.result.result.value : null;
};

await send("Page.enable"); await send("Runtime.enable"); await send("DOM.enable");
await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1100, deviceScaleFactor: 1, mobile: false });
await send("Page.navigate", { url: BASE + "#/console/elastic-dns-tunnel-iodine/dns/0" });
for (let i = 0; i < 120; i++) { if (await ev("!!document.querySelector('#table-wrap tbody tr')")) break; await sleep(150); }
await sleep(300);

async function setFile(path) {
  const doc = await send("DOM.getDocument", { depth: -1 });
  const node = await send("DOM.querySelector", { nodeId: doc.result.root.nodeId, selector: "#decl-input" });
  await send("DOM.setFileInputFiles", { files: [path], nodeId: node.result.nodeId });
  await sleep(900);
}

const snapshot = async () => ev(`(function(){
  var s = document.querySelector(".decl-summary");
  return {
    summary: s ? s.innerText.replace(/\\s+/g," ").trim() : "",
    state: (document.querySelector("#decl-state")||{}).textContent || "",
    note: (document.querySelector("#detail-panel .declared")||{}).innerText || "",
    chips: document.querySelectorAll("#table-wrap tbody .declared-chip").length,
    toast: (document.querySelector("#toasts")||{}).textContent || "",
    scores: Array.from(document.querySelectorAll("#table-wrap tbody tr")).map(function(tr){
      return ((tr.querySelector(".score")||{}).textContent || "").trim();
    })
  };
})()`);

const start = await snapshot();
await setFile(GOOD);
const good = await snapshot();
await setFile(BAD);
const bad = await snapshot();

ws.close();
process.stdout.write(JSON.stringify({ start, good, bad }), () => process.exit(0));
