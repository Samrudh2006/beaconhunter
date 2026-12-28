/* Pyodide worker: runs the real BeaconHunter engine on an uploaded capture. */
const PYODIDE_VERSION = "v0.28.0";
const BASE = `https://cdn.jsdelivr.net/pyodide/${PYODIDE_VERSION}/full/`;
let pyodide = null;

const status = (text) => postMessage({ type: "status", text });

onmessage = async (e) => {
  const m = e.data || {};
  if (m.type === "init") {
    try {
      status("downloading Pyodide");
      importScripts(BASE + "pyodide.js");
      pyodide = await loadPyodide({ indexURL: BASE });
      status("unpacking detector");
      // The hash comes from the worker URL, so the bundle is cached forever by
      // content and a new deploy is a new URL rather than a stale cache hit.
      const h = new URL(self.location.href).searchParams.get("z") || "";
      const zip = await (await fetch("beaconhunter.zip" + (h ? "?h=" + h : ""))).arrayBuffer();
      pyodide.FS.writeFile("/tmp/bh.zip", new Uint8Array(zip));
      await pyodide.runPythonAsync(`
import sys, zipfile
zipfile.ZipFile('/tmp/bh.zip').extractall('/tmp/bh')
sys.path.insert(0, '/tmp/bh')
from beaconhunter import analyze, detector
# The same list the CLI reads: this path is inside the bundle, and it is the
# 1M-row Tranco file. It used to name popular-domains-top100k.csv, which the
# bundle does not contain, so the browser ran with no name list at all while
# the CLI ran with a million names and the two could disagree on exactly the
# findings where rarity decides.
POP = analyze.load_popular_domains('/tmp/bh/data/popular-domains-top1m.csv.gz')
if not POP:
    raise RuntimeError('the name list is missing from the engine bundle: the browser would score differently from the CLI')
LAST = None
`);
      const names = await pyodide.runPythonAsync("len(POP)");
      postMessage({ type: "ready", names: Number(names) });
    } catch (err) {
      postMessage({ type: "error", error: String((err && err.message) || err) });
    }
    return;
  }
  if (m.type === "analyze") {
    try {
      const t0 = Date.now();
      pyodide.FS.writeFile("/tmp/" + m.name, new Uint8Array(m.buffer));
      const out = await pyodide.runPythonAsync(`
import json
r = analyze.analyze_capture('/tmp/${m.name}', popular_domains=POP, min_score=45.0)
LAST = r
json.dumps(r)
`);
      postMessage({ type: "result", json: out, ms: Date.now() - t0 });
    } catch (err) {
      // A file the engine cannot read is not an engine that failed to load: the
      // console has to be able to say which, because the two need different
      // answers from the reader.
      // Pyodide wraps the engine's exception in a Python traceback, and the
      // reader needs the sentence at the end of it, not the trace: "not a pcap or
      // pcapng file". The traceback is kept for the console log.
      const raw = String((err && err.message) || err);
      const lastLine = raw.trim().split("\n").filter(Boolean).pop() || raw;
      const named = lastLine.match(/^[A-Za-z_.]*(?:Error|Exception):\s*(.+)$/);
      postMessage({ type: "error", kind: "analyse", error: named ? named[1] : lastLine,
                    traceback: raw });
    }
    return;
  }
  if (m.type === "detector") {
    try {
      const spec = JSON.stringify(m.spec);
      // Both buttons run the rule against the capture in this tab. "Validate"
      // used to return matches: 0 without evaluating anything, so the page told a
      // visitor "Valid. 0 match(es) in this capture" about a capture it had not
      // looked at. A number describing a run that did not happen is the one thing
      // this console cannot print.
      const out = await pyodide.runPythonAsync(`
import json
spec = json.loads(${JSON.stringify(spec)})
problems = detector.validate(spec)
result = {"problems": problems, "matches": None, "hits": []}
if not problems:
    if LAST is None:
        result["note"] = "no capture is loaded, so the rule was checked but not run against traffic"
    else:
        rows = detector.rows_from_result(LAST)
        result = detector.run(spec, rows)
        result["problems"] = []
        result["absent"] = detector.absent_fields(spec, rows)
json.dumps(result)
`);
      postMessage({ type: "detector", result: JSON.parse(out) });
    } catch (err) {
      postMessage({ type: "error", error: String((err && err.message) || err) });
    }
  }
};
