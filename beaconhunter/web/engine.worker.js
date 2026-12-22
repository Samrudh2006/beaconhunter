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
      const zip = await (await fetch("beaconhunter.zip")).arrayBuffer();
      pyodide.FS.writeFile("/tmp/bh.zip", new Uint8Array(zip));
      await pyodide.runPythonAsync(`
import sys, zipfile
zipfile.ZipFile('/tmp/bh.zip').extractall('/tmp/bh')
sys.path.insert(0, '/tmp/bh')
from beaconhunter import analyze
POP = analyze.load_popular_domains('/tmp/bh/data/popular-domains-top100k.csv')
`);
      postMessage({ type: "ready" });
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
json.dumps(r)
`);
      postMessage({ type: "result", json: out, ms: Date.now() - t0 });
    } catch (err) {
      postMessage({ type: "error", error: String((err && err.message) || err) });
    }
  }
};
