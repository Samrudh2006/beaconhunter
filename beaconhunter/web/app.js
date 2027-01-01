/* BeaconHunter console.
 * Corpus captures are pre-analysed JSON; uploaded captures run through the
 * real Python engine compiled to WebAssembly (Pyodide) inside a worker.
 */
const state = {
  captures: [], eval: null, data: null, meta: null,
  tab: "beacons", q: "", filter: "all",
  selected: null, cases: {}, userCaptures: [],
  replay: { active: false, playing: false, t: 0, speed: 600, start: 0, end: 0, last: 0 },
  engine: "idle",
};
const API = { index: "/api/index.json", eval: "/api/eval.json", capture: (id) => `/api/capture/${id}.json`, live: true };
const CASES_KEY = "beaconhunter.cases.v1";
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Numbers are grouped the same way everywhere on the page, and the same way the CLI
// groups them: 628,761, never 6,28,761. A bare toLocaleString() follows the browser's
// locale, so a reader in India saw lakh grouping on a page written for an audience
// that reads 6,28,761 as a typo - and the same figure appeared in two styles in two
// places. Pin the locale at the call site so a default cannot creep back in.
const num = (v, d = 1) => (v == null || Number.isNaN(v) ? "–" : Number(v).toFixed(d));
function dur(s) {
  if (s == null) return "–";
  if (s < 120) return s.toFixed(0) + "s";
  if (s < 7200) return (s / 60).toFixed(0) + "m";
  if (s < 172800) return (s / 3600).toFixed(1) + "h";
  return (s / 86400).toFixed(1) + "d";
}
function clock(ts) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}
function loadCases() { try { state.cases = JSON.parse(localStorage.getItem(CASES_KEY) || "{}"); } catch (e) { state.cases = {}; } }
function saveCases() { try { localStorage.setItem(CASES_KEY, JSON.stringify(state.cases)); } catch (e) { /* private mode */ } }

/* ---------------------------------------------------------------- engine */
const engine = { worker: null, ready: false, loading: false, pending: null };
function setEngine(s, note) {
  state.engine = s;
  const pill = $("#engine-pill");
  if (pill) {
    pill.textContent = "engine " + s;
    pill.title = note || "";
    pill.className = "pill " + (s === "ready" ? "ok" : s === "error" ? "bad" : s === "loading" ? "busy" : "");
  }
}
async function engineHash() {
  // no-store: this is the one small file that tells a returning visitor their
  // cached engine is stale. Everything else is cached by content hash.
  try {
    const res = await fetch("engine.json", { cache: "no-store" });
    if (!res.ok) return "";
    const meta = await res.json();
    const zip = String(meta.sha256 || "").slice(0, 12);
    const code = String(meta.console_sha256 || "").slice(0, 12);
    return { zip, code };
  } catch (err) {
    return "";
  }
}
async function startEngine() {
  if (engine.worker || engine.loading) return;
  engine.loading = true;
  setEngine("loading", "Pyodide");
  const h = await engineHash();
  const q = h && h.code ? "?c=" + h.code + "&z=" + h.zip : "";
  try {
    engine.worker = new Worker("engine.worker.js" + q);
  } catch (err) {
    setEngine("error", "worker blocked");
    return;
  }
  engine.worker.onmessage = (e) => {
    const m = e.data || {};
    if (m.type === "status") setEngine("loading", m.text);
    if (m.type === "ready") { engine.ready = true; engine.loading = false; engine.names = m.names || 0; setEngine("ready", "local"); }
    if (m.type === "ready" && !engine.names) setEngine("error", "no name list");
    if (m.type === "error" && m.kind === "analyse") {
      // The engine is fine; the file is not. Say that, in the place the result
      // would have gone, instead of reporting an engine failure.
      if (engine.pending) {
        const err = new Error(m.error);
        err.kind = "analyse";
        engine.pending.reject(err);
        engine.pending = null;
      }
    } else if (m.type === "error") { engine.loading = false; setEngine("error", "load failed"); if (engine.pending) { engine.pending.reject(new Error(m.error)); engine.pending = null; } toast("Engine failed to load: " + m.error, "bad"); }
    if (m.type === "result" && engine.pending) {
      const p = engine.pending; engine.pending = null; p.resolve(m);
    }
  };
  engine.worker.postMessage({ type: "init" });
}
function engineAnalyze(name, buffer) {
  return new Promise((resolve, reject) => {
    if (!engine.worker) { reject(new Error("engine not started")); return; }
    engine.pending = { resolve, reject };
    engine.worker.postMessage({ type: "analyze", name, buffer }, [buffer]);
  });
}

/* ------------------------------------------------------------------ boot */
async function resolveApi() {
  try {
    const probe = await fetch("/api/index.json");
    if (probe.ok) return;
  } catch (e) { /* static build */ }
  API.index = "index.json"; API.eval = "eval.json"; API.capture = (id) => `captures/${id}.json`; API.live = false;
}

/* The build this console is, shown rather than left in a meta tag. The record is written by
   scripts/stamp_build.py; the demo is served from docs/, so it sits one directory up. A reader
   of the demo can then see which build they are looking at, and a console that stops agreeing
   with the record says so where a person meets it instead of passing a key-name comparison. */
async function showBuild() {
  const slot = document.getElementById("foot-build");
  if (!slot) return;
  for (const path of ["../build.json", "build.json"]) {
    try {
      const res = await fetch(path);
      if (!res.ok) continue;
      const record = await res.json();
      const short = String(record.short || record.commit || "").slice(0, 7);
      if (short) {
        slot.textContent = "build " + short;
        slot.setAttribute("title", "the commit this build was made from");
        return;
      }
    } catch (e) { /* try the next path */ }
  }
  slot.textContent = "build unknown";
}

async function boot() {
  loadCases();
  restoreDeclarations();
  renderDeclarations();
  showBuild();
  await resolveApi();
  const [index, ev] = await Promise.all([
    fetch(API.index).then((r) => r.json()).catch(() => ({ captures: [] })),
    fetch(API.eval).then((r) => r.json()).catch(() => null),
  ]);
  state.captures = index.captures || [];
  state.eval = ev;
  renderCorpus();
  renderSidebar();
  setEngine("idle", "loads on first pcap");
  const hash = location.hash.replace(/^#\/?/, "").split("/");
  if (hash.length >= 2 && state.captures.some((c) => c.id === hash[1])) {
    await openCapture(hash[1]);
    if (hash[2]) setTab(hash[2]);
    if (hash[3]) selectRow(Number(hash[3]));
    return;
  }
  // No capture is opened on arrival. The console starts on the empty state so
  // the first thing on screen is never a result the visitor did not ask for:
  // the corpus on the left is pre-analysed and labelled as such, and one click
  // opens it, but a landing page that already shows someone else's capture
  // reads as if it were the answer to their file.
  //
  // The exception is a visitor who came for the demo (?sample). A cold tab waits
  // about a minute for the Python runtime, so the published result for the same
  // capture goes up first from the committed run file and the engine recomputes it
  // underneath. The page says which of the two is in front of them. This runs after
  // resolveApi(), because before it the capture path still points at the live API
  // and the committed file 404s.
  if (new URLSearchParams(location.search).has("sample")) {
    state.provenance = "published";
    try {
      await openCapture("elastic-dns-tunnel-iodine");
      // Open on the detector that actually found something, the same rule an upload
      // follows. Landing on an empty Beacons tab while the finding sits one tab over is
      // the same failure as landing on an idle console.
      const d = state.data || {};
      setTab(d.flagged_dns ? "dns" : d.flagged_sessions ? "sessions" : "beacons");
      renderCapture();
    } catch (err) {
      state.provenance = null;   // no committed result to show: the engine run alone
    }
    loadSampleCapture({ quiet: true });
  }
}

function renderCorpus() {
  const ev = state.eval;
  const el = $("#corpus");
  if (!ev) { el.innerHTML = ""; return; }
  const c = ev.combined;
  const stats = [
    [c.tp + "/" + (c.tp + c.fn), "C2 endpoints"],
    [c.captures_detected + "/" + c.malware_captures, "captures hit"],
    [c.precision.toFixed(2), "precision"],
    [ev.dns.detected + "/" + ev.dns.captures, "DNS tunnel"],
  ];
  el.innerHTML = stats.map(([v, k]) => `<div class="stat"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join("");
  $("#foot-stats").textContent = `measured on ${state.captures.length} public captures · beacon precision ${c.precision} / recall ${c.recall} · session precision ${ev.sessions.precision} / recall ${ev.sessions.recall}`;
}

/* --------------------------------------------------------------- sidebar */
function renderSidebar() {
  const ul = $("#capture-list");
  ul.innerHTML = state.captures.map((cap) => {
    const flags = cap.flagged_beacons + cap.flagged_sessions + cap.flagged_dns;
    return `<li data-id="${esc(cap.id)}" class="${state.meta && state.meta.id === cap.id ? "active" : ""}">
      <div class="cap-top"><span class="cap-name">${esc(cap.family || cap.file)}</span>
      <span class="badge ${esc(cap.kind)}">${esc(cap.kind)}</span></div>
      <div class="cap-sub">${esc(dur(cap.duration_s))} · ${cap.flows.toLocaleString("en-US")} flows · ${flags} flagged</div></li>`;
  }).join("");
  ul.querySelectorAll("li").forEach((li) => { li.onclick = () => openCapture(li.dataset.id); });
  const yours = $("#your-captures");
  if (!state.userCaptures.length) { yours.innerHTML = ""; return; }
  yours.innerHTML = `<div class="group-label">Your captures</div>` + state.userCaptures.map((c) =>
    `<div class="user-cap ${state.meta && state.meta.id === c.id ? "active" : ""}" data-id="${esc(c.id)}">
       <span class="cap-name">${esc(c.name)}</span><span class="cap-sub">${esc(c.note)}</span></div>`).join("");
  yours.querySelectorAll(".user-cap").forEach((el) => {
    el.onclick = () => {
      const cap = state.userCaptures.find((c) => c.id === el.dataset.id);
      state.meta = { id: cap.id, family: cap.name, kind: "upload" };
      state.data = cap.data;
      state.tab = "beacons"; state.selected = null; resetReplay();
      renderSidebar(); renderCapture();
    };
  });
}

/* ---------------------------------------------------------------- capture */
async function openCapture(id) {
  const meta = state.captures.find((c) => c.id === id) || { id, family: id, file: id };
  $("#detail").innerHTML = `<div class="state"><h3>${esc(meta.family || meta.file)}</h3>
    <div style="width:min(420px,100%)"><div class="skeleton" style="width:70%"></div><div class="skeleton" style="width:90%"></div><div class="skeleton" style="width:55%"></div></picture>
    <p><span class="spinner"></span> loading the measured result</p></div>`;
  let data;
  try {
    const res = await fetch(API.capture(id));
    if (!res.ok) throw new Error("HTTP " + res.status);
    data = await res.json();
  } catch (err) {
    $("#detail").innerHTML = `<div class="error">Could not load this capture (${esc(err.message)}).
      <div style="margin-top:12px"><button class="ghost" id="retry">retry</button></div></div>`;
    const b = $("#retry");
    if (b) b.onclick = () => openCapture(id);
    return;
  }
  state.meta = meta; state.data = data;
  const counts = tabCounts(data);
  state.tab = pickTab(counts); state.tabNote = tabNote(state.tab, counts);
  state.selected = null; state.q = ""; state.filter = "all";
  resetReplay();
  renderSidebar();
  renderCapture();
}

function findings() {
  const d = state.data || {};
  const out = [];
  (d.beacons || []).filter((b) => b.score >= 45).forEach((b) => out.push({
    det: "beacon", id: `${b.server}:${b.server_port}`, score: b.score, tier: b.tier,
    time: b.first_seen, label: `${b.client} → ${b.server}`, port: b.server_port,
    context: b.sni || (b.asn && b.asn.org) || "", raw: b,
  }));
  (d.sessions || []).filter((s) => s.score >= 50).forEach((s) => out.push({
    det: "session", id: `${s.server}:${s.server_port}`, score: s.score, tier: s.tier,
    time: s.first_seen, label: `${s.client} → ${s.server}`, port: s.server_port,
    context: s.sni || "", raw: s,
  }));
  (d.dns_tunnels || []).filter((t) => t.score >= 45).forEach((t) => out.push({
    det: "dns", id: t.domain, score: t.score, tier: t.tier, time: t.first_seen,
    label: `${t.client} → ${t.domain}`, port: 53, context: `${t.queries} queries`, raw: t,
  }));
  return out.sort((a, b) => (a.time || 0) - (b.time || 0))
    .map((f) => Object.assign(f, { raw: annotate(f.raw) }));
}
/* ------------------------------------------------------------------ declared
   A declarations file names hosts and destinations the operator knows are theirs. The
   rules are the CLI's, in the same words: a match is annotated with who declared it and
   when, and nothing else happens - no score, no band, no row order, no count. The file is
   read in this tab, like the capture; nothing is uploaded. */
const DECL_EXAMPLE = "operator-infrastructure.json";
const DECL_REMEMBER_KEY = "bh.declarations";
function parseDeclarations(text, source) {
  let data;
  try { data = JSON.parse(text); } catch (err) { throw new Error("not JSON: " + err.message); }
  if (data && !Array.isArray(data)) data = data.declared || data.entries || null;
  if (!Array.isArray(data)) throw new Error("expected a list, or an object with a declared list");
  const entries = [];
  data.forEach((row, i) => {
    if (!row || typeof row !== "object") throw new Error("entry " + (i + 1) + " is not an object");
    const host = String(row.host || "").trim();
    const destination = String(row.destination || "").trim();
    if (!host && !destination) throw new Error("entry " + (i + 1) + " needs a host, a destination, or both");
    entries.push({ host, destination, note: String(row.note || "").trim(),
                   declared_on: String(row.declared_on || "").trim() });
  });
  return { entries, source: source || "declarations.json" };
}
function matchDeclaration(row) {
  const decl = state.declared;
  if (!decl || !decl.entries.length || !row) return null;
  const host = row.client || row.host || "";
  const destination = row.server || row.domain || row.qname || "";
  for (const entry of decl.entries) {
    if (entry.host && entry.host !== host) continue;
    if (entry.destination && entry.destination !== destination) continue;
    return entry;
  }
  return null;
}
function annotate(row) {
  const hit = matchDeclaration(row);
  return hit ? Object.assign({}, row, { declared: Object.assign({}, hit, { source: state.declared.source }) }) : row;
}
function declaredSummary(d) {
  const decl = state.declared;
  if (!decl || !decl.entries.length) return "";
  const kinds = [["beacons", "beacon"], ["sessions", "session"], ["dns_tunnels", "dns tunnel"]];
  let total = 0;
  let named = 0;
  const sections = [];
  for (const [key, kind] of kinds) {
    const flagged = (d[key] || []).filter((r) => (r.score || 0) >= (key === "beacons" ? 50 : key === "dns_tunnels" ? 45 : 50));
    const hits = flagged.filter((r) => matchDeclaration(r));
    total += flagged.length;
    named += hits.length;
    if (!hits.length) continue;
    sections.push(`<p class="decl-kind">declared, annotated and not suppressed (${kind}):</p>
      <ul class="decl-rows">${hits.map((r) => `<li>${esc((r.client || r.host || "?") + " -> " + (r.server || r.domain || "?"))} <span>declared by the operator on ${esc((matchDeclaration(r).declared_on) || "an unrecorded date")}, from ${esc(decl.source)} - annotated, not suppressed</span></li>`).join("")}</ul>`);
  }
  // The same sentence the CLI prints, in the same words, because the person comparing the
  // two surfaces is the person this feature is for.
  return `<div class="decl-summary" role="note">
    <p><b>${total} finding(s) flagged, ${named} of them on infrastructure you declared (${esc(decl.source)})</b></p>
    ${sections.join("")}
  </div>`;
}
function renderDeclarations() {
  const stateEl = $("#decl-state");
  const sourceEl = $("#decl-source");
  const remember = $("#decl-remember");
  if (!stateEl) return;
  const decl = state.declared;
  if (!decl || !decl.entries.length) {
    stateEl.textContent = "No declarations file. Every finding keeps its score and its place; nothing is annotated.";
    sourceEl.textContent = "";
    if (remember) remember.checked = false;
    return;
  }
  stateEl.textContent = `${decl.entries.length} declaration(s) from ${decl.source}, ` +
    (decl.remembered ? "remembered in this tab (session storage) until it is closed."
                     : "in memory for this page only - a reload forgets it.");
  sourceEl.textContent = decl.entries.map((e) => [e.host, e.destination].filter(Boolean).join(" -> ")).join(", ");
  if (remember) remember.checked = !!decl.remembered;
}
async function useDeclarations(decl, remember) {
  state.declared = { entries: decl.entries, source: decl.source, remembered: !!remember };
  if (remember) {
    try { sessionStorage.setItem(DECL_REMEMBER_KEY, JSON.stringify({ entries: decl.entries, source: decl.source })); } catch (e) { /* storage off */ }
  } else {
    try { sessionStorage.removeItem(DECL_REMEMBER_KEY); } catch (e) { /* storage off */ }
  }
  renderDeclarations();
  if (state.data) renderCapture();
}
function restoreDeclarations() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(DECL_REMEMBER_KEY) || "null");
    if (saved && Array.isArray(saved.entries)) {
      state.declared = { entries: saved.entries, source: saved.source || DECL_EXAMPLE, remembered: true };
      return true;
    }
  } catch (e) { /* nothing remembered, or storage off */ }
  state.declared = { entries: [], source: "", remembered: false };
  return false;
}

const keyOf = (f) => `${state.meta.id}|${f.det}|${f.id}`;
function caseOf(f) { return state.cases[keyOf(f)] || { status: "new" }; }

/* When this page is served by `beaconhunter serve`, a decision is written to
   the case file through the server, so it survives a different browser and is
   the same record the CLI reads. On the static site there is no server and the
   decision stays in this browser's storage, which the drawer says out loud. */
const CASE_API = "/api/cases";
/* The panel's own statuses are not the store's states: a false positive is a
   benign decision, an assignment is a triage, and the store refuses anything it
   does not know rather than storing a word it cannot act on. */
const CASE_STATES = { fp: "benign", assigned: "triaged", closed: "closed", new: "new" };
async function caseApiOpen(f, patch) {
  try {
    const openRes = await fetch(CASE_API + "/open", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: keyOf(f), sensor: state.meta.id, client: f.raw.client,
        server: f.raw.server, server_port: f.port, score: f.raw.score || 0,
        by: "console", reason: patch.reason || "",
      }),
    });
    if (!openRes.ok) return null;
    const opened = await openRes.json();
    const markRes = await fetch(CASE_API + "/mark", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: opened.case.id, state: CASE_STATES[patch.status] || patch.status,
        reason: patch.reason || "set in the console", by: "console", scope: "endpoint",
      }),
    });
    return markRes.ok ? (await markRes.json()).stats : null;
  } catch (err) {
    return null;
  }
}
function setCase(f, patch) {
  const k = keyOf(f);
  const prev = state.cases[k] || { status: "new" };
  state.cases[k] = { ...prev, ...patch, at: new Date().toISOString() };
  saveCases();
  if (patch.status && window.location.protocol.startsWith("http")) caseApiOpen(f, patch);
  renderTable(); renderDetail(); renderDrawer(); renderCaseCount();
}

function resetReplay() {
  const d = state.data || {};
  state.replay = { active: false, playing: false, t: d.start_ts || 0, speed: 600, start: d.start_ts || 0, end: d.end_ts || 0, last: 0 };
}

function renderCapture() {
  const d = state.data, meta = state.meta || {};
  const all = findings();
  const flagged = all.length;
  $("#detail").innerHTML = `
    <div class="detail-head">
      <div><h2>${esc(meta.family || d.file)}</h2><div class="file">${esc(d.file)}</div></picture>
      <span class="badge ${esc(meta.kind || "malware")}">${esc(meta.kind || "")}</span>
    </div>
    <div class="chips">
      <span class="chip">packets <b>${(d.packets_total || 0).toLocaleString("en-US")}</b></span>
      <span class="chip">flows <b>${(d.flows || 0).toLocaleString("en-US")}</b></span>
      <span class="chip">duration <b>${dur(d.duration_s)}</b></span>
      <span class="chip">hosts <b>${esc((d.monitored_hosts || []).join(", ") || "–")}</b></span>
      <span class="chip">findings <b>${flagged}</b></span>
      ${timingChip(d)}
      ${verdictChip(meta.id)}
      <button class="ghost" id="export-json" title="Download this capture's full analysis as JSON - the file beaconhunter export --json-path reads">${icon("export", 12)} export analysis</button>
    </div>
    ${declaredSummary(d)}
    ${warnStrip(d)}
    ${discountNote(d)}
    ${provenanceNote(d)}
    ${coverageNote(d)}
    <div class="toolbar">
      <input id="search" class="search" type="search" placeholder="Search host, port, SNI, reason…  ( / )" value="${esc(state.q)}">
      <div class="filters" id="filters">
        ${["all", "new", "assigned", "fp", "closed"].map((f) => `<button class="fchip ${state.filter === f ? "on" : ""}" data-filter="${f}">${f === "fp" ? "false positive" : f}</button>`).join("")}
      </div>
      <div class="replay">
        <button id="replay-btn" class="ghost" title="Replay alerts (R)">${icon(state.replay.playing ? "close" : "replay", 13)} replay</button>
        <select id="speed" title="Replay speed">
          ${[60, 600, 3600, 86400].map((s) => `<option value="${s}" ${state.replay.speed === s ? "selected" : ""}>${s}×</option>`).join("")}
        </select>
        <div class="progress" id="progress" title="Seek"><i id="progress-fill"></i></div>
        <span class="clock mono" id="clock">${clock(d.start_ts)}</span>
      </div>
      <button class="ghost" id="cases-btn">${icon("case", 13)} cases <b id="case-count">0</b></button>
    </div>
    <div class="tabs" id="tabs">
      ${[["overview", "Overview", "overview"], ["beacons", "Beacons", "beacon"], ["sessions", "Sessions", "session"],
         ["dns", "DNS tunnels", "dns"], ["tls", "TLS / JA3", "tls"]].map(([k, label, ico]) =>
        `<button data-tab="${k}" class="${state.tab === k ? "active" : ""}">${icon(ico, 14)}<span>${label}</span></button>`).join("")}
    </div>
    ${state.tabNote ? `<p class="note" id="tab-note">${esc(state.tabNote)}</p>` : ""}
    <div id="table-wrap"></div>
    <div id="detail-panel"></div>`;

  $("#search").oninput = (e) => { state.q = e.target.value; renderTable(); };
  $("#filters").querySelectorAll("button").forEach((b) => { b.onclick = () => { state.filter = b.dataset.filter; renderCapture(); }; });
  $("#tabs").querySelectorAll("button").forEach((b) => { b.onclick = () => setTab(b.dataset.tab); });
  const tb = document.querySelector(".toolbar");
  if (tb) tb.style.display = state.tab === "overview" ? "none" : "";
  $("#replay-btn").onclick = toggleReplay;
  $("#speed").onchange = (e) => { state.replay.speed = Number(e.target.value); };
  $("#progress").onclick = (e) => {
    const r = e.currentTarget.getBoundingClientRect();
    const frac = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    state.replay.t = state.replay.start + frac * (state.replay.end - state.replay.start);
    renderTable(); renderReplayUI();
  };
  $("#cases-btn").onclick = openDrawer;
  const exportBtn = $("#export-json");
  if (exportBtn) exportBtn.onclick = exportAnalysis;
  renderCaseCount();
  renderTable();
  renderDetail();
  if (state.replay.active) renderReplayUI();
}

function renderUnanalysable(reason) {
  // The third case the coverage panel has to cover: a file nothing could be read
  // from. The page must not fall back to the empty state, which reads as "nothing
  // to see" rather than "nothing could be read".
  const detail = $("#detail");
  if (!detail) return;
  detail.innerHTML = `<div class="detail-head"><div><h2>this file could not be analysed</h2>
      <div class="file">${esc(reason || "unknown reason")}</div></div></div>
    <div class="capture-warn" role="status"><b>nothing was scored, and that is not the same as a clean capture</b>
      <ul><li>the engine reads pcap and pcapng files, with Ethernet, raw IP, Linux cooked capture (SLL and SLL2), loopback and null link types</li>
      <li>a capture saved by a tool that wrote something else - a text export, a zip, a truncated download - fails here rather than scoring as an empty result</li></ul>
      <span>Re-export the capture as .pcap or .pcapng and load it again.</span></div>`;
}

// The same reasons, in the same words the CLI uses. "not tcp or udp" and "not TCP
// or UDP" are the same fact on two surfaces, and a reader comparing them should not
// have to check whether they mean the same thing.
const SKIP_LABELS = {
  not_tcp_or_udp: "not TCP or UDP",
  icmp: "ICMP (not scored)",
  arp: "ARP",
  llc_snap: "802.3 LLC/SNAP",
  fragment: "fragment",
  unreadable_link: "unreadable link layer",
  truncated_header: "truncated header",
  malformed_header: "malformed header",
  not_ipv6: "not IPv6",
  not_ipv4: "not IPv4",
  not_ip: "not IP",
};

function timingChip(d) {
  // A timing is only evidence about the machine that produced it. The committed run file
  // carries the maintainer's numbers, and this box's are a cold read on a loaded machine -
  // 18.0 s beside a capture the reader did not run reads as a property of the capture, and
  // they would compare it with their own. So the chip is shown only when the engine ran in
  // this tab, where the number is about the reader's machine and they can act on it.
  if (!d || !d.timing || state.provenance !== "tab") return "";
  return `<span class="chip" title="measured in this tab, on this machine">ingest <b>${(d.timing.ingest_s || 0).toFixed(2)}s</b> · scoring <b>${(d.timing.scoring_s || 0).toFixed(2)}s</b></span>`;
}

function provenanceNote(d) {
  // Two results for one capture, and the reader has to know which one is on screen:
  // the published number from the committed run file, or the same capture computed in
  // this tab a moment ago. Saying it is the difference between a demo and a claim.
  if (!state.provenance) return "";
  const what = state.provenance === "published"
    ? `<b>the published result, from the committed run file</b>
       <span>This is the number the repository publishes for this capture. The engine is
       starting in this tab and will recompute it here; the page will say when it has.</span>`
    : `<b>computed in this tab, just now</b>
       <span>The same capture the published result describes, run through the same engine
       in your browser. Nothing was uploaded.</span>`;
  return `<div class="capture-note provenance" role="status">${what}</div>`;
}

function coverageNote(d) {
  // An empty ranking is an answer only if the reader can see the net that
  // produced it. Deliberately written as what the tool did not look at: it must
  // never read as "the capture is clean".
  const c = d && d.coverage;
  if (!c) return "";
  const bits = [];
  bits.push(`${(c.flows || 0).toLocaleString("en-US")} flows (${(c.tcp_flows || 0).toLocaleString("en-US")} TCP, ${(c.udp_flows || 0).toLocaleString("en-US")} UDP)`);
  bits.push(`${(c.candidates_scored || 0).toLocaleString("en-US")} destination${c.candidates_scored === 1 ? "" : "s"} scored as ${c.candidates_scored === 1 ? "a check-in candidate" : "check-in candidates"}`);
  if (c.candidates_discounted) bits.push(`${c.candidates_discounted} of them discounted on the destination's own name`);
  if (c.tcp_flows && !c.tcp_flows_with_handshake) bits.push("no TCP handshake, so no session could be built");
  if (c.sessions_built) bits.push(`${c.sessions_built.toLocaleString("en-US")} sessions built`);
  if (c.excluded_browser_stack) bits.push(`${c.excluded_browser_stack} dropped as a browser stack (ALPN h2)`);
  if (c.quic_flows) bits.push(`${c.quic_flows} QUIC flows scored on timing only`);
  if (c.quic_unparsed) bits.push(`${c.quic_unparsed} UDP flows to a QUIC port did not parse`);
  if (c.dns_queries) bits.push(`${c.dns_queries.toLocaleString("en-US")} DNS queries`);
  if (c.frames_skipped) {
    const why = Object.entries(c.skipped_by_reason || {}).sort((a, b) => b[1] - a[1])
      .map(([k, v]) => `${v.toLocaleString("en-US")} ${SKIP_LABELS[k] || k.replace(/_/g, " ")}`).join(", ");
    // "not scored", not "could not be read": most of these frames were read
    // perfectly well and are outside the detector's scope (a UDP frame on a
    // non-QUIC port, a fragment). Saying they could not be read claims a failure
    // the engine did not have.
    bits.push(`${c.frames_skipped.toLocaleString("en-US")} of ${(c.frames || 0).toLocaleString("en-US")} frames not scored${why ? " (" + why + ")" : ""}`);
  }
  // A finding shown against the net that produced it: one hit out of forty
  // candidates and one hit out of one are different claims, and the reader should
  // be able to tell which they are looking at without opening another page.
  const flagged = findings().length;
  bits.push(`${flagged} finding${flagged === 1 ? "" : "s"} from ${(c.candidates_scored || 0).toLocaleString("en-US")} candidate destination${c.candidates_scored === 1 ? "" : "s"}`);
  return `<div class="capture-note coverage" role="status">
    <b>what this capture contains, and what was not scored</b>
    <span>${esc(bits.join(" · "))}. Nothing here says the capture is clean; it says what the tool could see.</span></div>`;
}

function discountNote(d) {
  // A capture can be clean and still have had candidates: the engine scores every
  // destination it sees, and the ones below the cutoff are interesting when it
  // discounted them because the destination named itself as ordinary
  // infrastructure. Without this line the console says "no findings" and hides
  // that it looked.
  const rows = (d && d.beacons) || [];
  const below = rows.filter((b) => (b.score || 0) < 55 && (b.score || 0) > 0);
  const discounted = below.filter((b) => (b.benign_evidence || 0) > 0);
  if (!discounted.length) return "";
  const top = discounted.slice().sort((a, b) => (b.score || 0) - (a.score || 0))[0];
  const why = (top.benign_reasons || [])[0] || "the destination is ordinary infrastructure";
  return `<div class="capture-note" role="status">
    <b>${discounted.length} of ${below.length} candidate check-in${below.length === 1 ? "" : "s"} below the cutoff ${discounted.length === 1 ? "was" : "were"} discounted</b>
    <span>Highest: ${esc(top.server)}:${esc(String(top.server_port))} scored ${num(top.score)} - ${esc(why)}.</span></div>`;
}

function warnStrip(d) {
  const warns = (d && d.capture_warnings) || [];
  if (!warns.length) return "";
  return `<div class="capture-warn" role="status"><b>the engine could not see everything in this capture</b>
    <ul>${warns.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
    <span>An empty or short ranking here is a property of the capture, not a verdict on the traffic.</span></div>`;
}

function verdictChip(id) {
  const eps = ((state.eval && state.eval.combined && state.eval.combined.endpoints) || []).filter((e) => e.capture === id);
  if (!eps.length) return `<span class="chip">labelled C2 <b>none expected</b></span>`;
  const hit = eps.filter((e) => e.detected).length;
  const cls = hit === eps.length ? "score high" : hit ? "score medium" : "score low";
  return `<span class="chip">labelled C2 <b class="${cls}" style="padding:1px 6px">${hit}/${eps.length}</b> detected</span>`;
}

function setTab(tab) {
  state.tab = tab;
  state.tabNote = "";  // the reader chose this tab; the console stops explaining its own choice
  const stale = $("#tab-note");
  if (stale) stale.remove();
  const tb = document.querySelector(".toolbar");
  if (tb) tb.style.display = tab === "overview" ? "none" : "";
  const panel = $("#detail-panel");
  if (panel) panel.style.display = tab === "overview" ? "none" : "";
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  state.selected = null;
  renderTable(); renderDetail();
}

/* ------------------------------------------------------------------ table */
function visibleFindings() {
  const now = state.replay.active ? state.replay.t : Infinity;
  const q = state.q.trim().toLowerCase();
  return findings().filter((f) => {
    const detForTab = { beacons: "beacon", sessions: "session", dns: "dns" }[state.tab];
    if (detForTab && f.det !== detForTab) return false;
    if (f.time && f.time > now) return false;
    const c = caseOf(f).status;
    if (state.filter !== "all" && c !== state.filter) return false;
    if (!q) return true;
    const hay = [f.label, f.port, f.context, f.tier, (state.meta && (state.meta.family + " " + state.meta.file)) || "",
      ...(f.raw.reasons || []), f.raw.sni, f.raw.org, f.raw.domain, f.raw.ja3].join(" ").toLowerCase();
    return hay.includes(q);
  }).sort((a, b) => b.score - a.score);
}

function statusBadge(f) {
  const c = caseOf(f);
  const map = { new: ["new", ""], assigned: ["assigned", "warn"], closed: ["closed", "ok"], fp: ["false positive", "muted"] };
  const [label, cls] = map[c.status] || map.new;
  return `<span class="status ${cls}" title="${esc(c.reason || "")}">${label}</span>`;
}

function renderTable() {
  const wrap = $("#table-wrap");
  if (!wrap) return;
  if (state.tab === "overview") return renderOverview(wrap);
  if (state.tab === "tls") return renderTls(wrap);
  const rows = visibleFindings();
  if (!rows.length) {
    const hasAny = state.data && ((state.data.beacons || []).length || (state.data.sessions || []).length || (state.data.dns_tunnels || []).length);
    wrap.innerHTML = `<div class="state">${icon("empty", 28)}<h3>${hasAny ? "No findings match this filter" : "No findings in this capture"}</h3>
      <p>${hasAny ? "Clear the search or switch the status filter to see the rest." : "Beacon detection needs repeated, evenly spaced check-ins. An interactive RAT session can be real C2 and still not look periodic."}</p></div>`;
    return;
  }
  wrap.innerHTML = `<table><thead><tr>
    <th>score</th><th>detector</th><th>flow</th><th>port</th><th>interval</th><th>context</th><th>status</th><th class="actions-col">actions</th>
  </tr></thead><tbody>${rows.map((f, i) => {
    const extra = f.det === "beacon" ? `${num(f.raw.interval_median, 2)}s` : f.det === "session" ? `${(f.raw.packets || 0).toLocaleString("en-US")} pkts` : `${f.raw.queries} q`;
    return `<tr data-i="${i}" class="${state.selected === i ? "sel" : ""}">
      <td data-label="score"><span class="score ${esc(f.tier)}">${num(f.score)}</span></td>
      <td data-label="detector">${esc(f.det)}</td>
      <td data-label="flow" class="mono">${esc(f.label)}${f.raw.declared ? ` <span class="declared-chip" title="${esc(declaredLine(f.raw))}">declared</span>` : ""}</td>
      <td data-label="port" class="mono">${f.port}</td>
      <td data-label="evidence" class="mono">${esc(extra)}</td>
      <td data-label="context">${esc((f.context || "").slice(0, 46))}</td>
      <td data-label="status">${statusBadge(f)}</td>
      <td class="actions-col">${rowActions()}</td></tr>`;
  }).join("")}</tbody></table>`;
  wrap.querySelectorAll("tbody tr").forEach((tr) => {
    tr.onclick = (e) => {
      if (e.target.closest("button")) return;
      selectRow(Number(tr.dataset.i));
    };
  });
  wrap.querySelectorAll("button[data-act]").forEach((b) => {
    b.onclick = (e) => {
      e.stopPropagation();
      const i = Number(b.closest("tr").dataset.i);
      state.selected = i;
      doAction(rows[i], b.dataset.act);
    };
  });
}

function rowActions() {
  return `<button class="rowbtn" data-act="fp" title="Mark false positive (F)">FP</button>
          <button class="rowbtn" data-act="assign" title="Assign to me (A)">assign</button>
          <button class="rowbtn" data-act="close" title="Close (C)">close</button>
          <button class="rowbtn" data-act="export" title="Export ticket (E)">ticket</button>`;
}

function selectRow(i) {
  state.selected = i;
  document.querySelectorAll("#table-wrap tbody tr").forEach((tr) => tr.classList.toggle("sel", Number(tr.dataset.i) === i));
  renderDetail();
  revealDetail();
}

/* The detail panel is what selecting a row produces, and it sits below the table. Measured
   at 1440x1000 before this: the panel began at y=988 with a height of 456, so 12 of its 456
   pixels were on screen - following a link to a row, or clicking one, looked like nothing
   had happened. Scroll the least that puts the panel in view; "nearest" leaves the selected
   row on screen when it fits, which "start" does not. Nothing scrolls when the panel is
   already in view, so a row click near the bottom of a short table stays still. */
function revealDetail() {
  const panel = $("#detail-panel");
  if (!panel || !panel.getBoundingClientRect) return;
  const r = panel.getBoundingClientRect();
  if (!r.height) return;
  const seen = Math.max(0, Math.min(r.bottom, window.innerHeight) - Math.max(r.top, 0));
  if (seen >= 300 && r.top >= 0) return;   // enough of it is already there
  if (panel.scrollIntoView) panel.scrollIntoView({ block: "nearest" });
}

function renderTls(wrap) {
  const ja3 = (state.data && state.data.ja3) || [];
  const ja3s = (state.data && state.data.ja3s) || [];
  const quic = (state.data && state.data.quic) || {};
  const client = ja3.length ? `<table><thead><tr><th>JA3</th><th>JA4</th><th>flows</th><th>SNI seen</th><th>intel</th></tr></thead><tbody>
    ${ja3.map((j) => `<tr><td data-label="JA3" class="mono">${esc(j.ja3)}</td>
      <td data-label="JA4" class="mono">${esc(j.ja4 || "-")}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="SNI seen">${esc((j.snis || []).join(", ") || "-")}</td>
      <td data-label="intel">${j.blocklisted ? '<span class="score high">blocklisted</span>' : "-"}</td></tr>`).join("")}
    </tbody></table><p class="note">JA3 hashes the order of the client's lists, so Chrome's per-connection shuffling gives one browser many values. JA4 sorts before hashing and keeps one value per client build. A blocklist match is strong evidence; a missing match means nothing.</p>`
    : `<p class="note">No TLS ClientHello parsed in this capture.</p>`;
  const server = ja3s.length ? `<h3 class="sub">Server fingerprints</h3><table><thead><tr><th>JA3S</th><th>JA4S</th><th>version</th><th>cipher</th><th>flows</th><th>servers seen</th></tr></thead><tbody>
    ${ja3s.map((j) => `<tr><td data-label="JA3S" class="mono">${esc(j.ja3s)}</td>
      <td data-label="JA4S" class="mono">${esc(j.ja4s || "-")}</td>
      <td data-label="version" class="mono">${esc(String(j.version))}</td>
      <td data-label="cipher" class="mono">${esc(String(j.cipher))}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="servers seen" class="mono">${esc((j.servers || []).slice(0, 3).join(", ") || "-")}</td></tr>`).join("")}
    </tbody></table><p class="note">JA3S is the server's answer: version, chosen cipher and extension list. A server keeps one value across every connection it accepts. JA4S is the same answer in FoxIO's JA4 shape: the cipher is written out rather than hashed because a server selects one, and the extension list is hashed in the order the server sent it rather than sorted, because that order separates one server build from another. Two edges, stated rather than hidden: a ServerHello whose ALPN value is not shaped as RFC 7301 says gets the 00 ALPN code, where other tooling may read those bytes differently, and JA4S over QUIC and DTLS is not computed here.</p>` : "";
  const ja4h = (state.data && state.data.ja4h) || [];
  const httpTable = ja4h.length ? `<h3 class="sub">HTTP client fingerprints (JA4H)</h3><table><thead><tr><th>JA4H</th><th>method</th><th>headers</th><th>requests</th><th>hosts</th></tr></thead><tbody>
    ${ja4h.map((j) => `<tr><td data-label="JA4H" class="mono">${esc(j.ja4h)}</td>
      <td data-label="method" class="mono">${esc(j.method || "-")}</td>
      <td data-label="headers" class="mono">${j.headers}</td>
      <td data-label="requests" class="mono">${j.count}</td>
      <td data-label="hosts" class="mono">${esc((j.hosts || []).slice(0, 2).join(", ") || "-")}</td></tr>`).join("")}
    </tbody></table><p class="note">JA4H is the request's shape: the method, the HTTP version, whether a Cookie and a Referer came with it, the header count and the Accept-Language, then three hashes - the header names in the order the client wrote them, the sorted cookie names and the sorted pairs. Two edges, stated rather than hidden: a method outside the specification's table writes 00, and a request the parser cannot read produces no fingerprint rather than a partial one.</p>` : "";
  const ja4 = (state.data && state.data.ja4) || [];
  const clientJa4 = ja4.length ? `<h3 class="sub">Client fingerprints (JA4)</h3><table><thead><tr><th>JA4</th><th>flows</th><th>JA3 behind it</th><th>SNI seen</th></tr></thead><tbody>
    ${ja4.map((j) => `<tr><td data-label="JA4" class="mono">${esc(j.ja4)}</td>
      <td data-label="flows" class="mono">${j.count}</td>
      <td data-label="JA3 behind it" class="mono">${esc(j.ja3 || "-")}</td>
      <td data-label="SNI seen">${esc((j.snis || []).slice(0, 2).join(", ") || "-")}</td></tr>`).join("")}
    </tbody></table><p class="note">JA4 sorts the cipher and extension lists before hashing and folds in ALPN, the supported versions and the signature algorithms, so a client build keeps one value where JA3 drifts. One JA3 can cover several JA4s, which is why this table is counted on its own.</p>` : "";
  const quicNote = quic.flows
    ? `<p class="note">${quic.flows} QUIC flow${quic.flows === 1 ? "" : "s"} (${esc((quic.versions || []).join(", ") || "unknown version")}), ${quic.initial} of them Initial. The header is read; the handshake inside it is encrypted, so these flows are scored on timing and packet sizes and carry no TLS fingerprint.</p>`
    : (quic.unparsed_udp ? `<p class="note">${quic.unparsed_udp} UDP flow(s) to a QUIC port did not parse as QUIC and were not fingerprinted.</p>` : "");
  wrap.innerHTML = client + server + clientJa4 + httpTable + quicNote;
}

/* ----------------------------------------------------------------- detail */
/* The operator's declared infrastructure, said in the console the way the CLI and the
   exports say it. The annotation is added and nothing else moves: the score, the band,
   the position in the ranking and every count on screen come from fields this never
   touches. A reader who could mistake it for a dismissal is the failure mode, so the
   line ends by saying it is not one. */
function declaredLine(raw) {
  const d = raw && raw.declared;
  if (!d) return "";
  const when = d.declared_on || "an unrecorded date";
  const from = d.source || "a declarations file";
  const who = d.note ? " · " + d.note : "";
  return "declared by the operator on " + when + ", from " + from + " - annotated, not suppressed" + who;
}
window.bhDeclaredLine = declaredLine;

function renderDetail() {
  const panel = $("#detail-panel");
  if (!panel || state.tab === "overview") { if (panel) panel.innerHTML = ""; return; }
  const rows = visibleFindings();
  const f = rows[state.selected == null ? 0 : state.selected] || rows[0];
  if (!f) { panel.innerHTML = ""; return; }
  const c = caseOf(f);
  const reasons = (f.raw.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  // The engine records why it discounted a finding as well as why it scored one.
  // Shown separately, because "31.3 instead of 85" is a question the analyst has
  // and the answer is that the destination named itself as ordinary infrastructure.
  const benign = (f.raw.benign_reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  const comp = f.raw.components || null;
  const bars = comp ? `<div class="bars">${["regularity", "volume", "payload", "rarity", "anomaly"].map((k) =>
    `<div class="bar"><span>${k}</span><i class="${comp[k] < 0.4 ? "low" : ""}" style="width:${Math.round((comp[k] || 0) * 100)}%"></i><span>${num(comp[k], 2)}</span></div>`).join("")}</div>` : "";
  const facts = f.det === "beacon" ? `
      <dt>interval</dt><dd>${num(f.raw.interval_median, 2)} s · jitter ${num(f.raw.jitter_pct)}%</dd>
      <dt>events / span</dt><dd>${f.raw.events} over ${dur(f.raw.span_seconds)} · on-beat ${(100 * f.raw.beat_coverage).toFixed(0)}%</dd>
      <dt>method</dt><dd>${esc(f.raw.method)}${f.raw.sessions > 1 ? " · " + f.raw.sessions + " sessions" : ""}</dd>
      <dt>server</dt><dd>${esc(f.raw.sni || "no SNI")}${f.raw.asn && f.raw.asn.asn ? " · AS" + f.raw.asn.asn + " " + esc(f.raw.asn.org || "") : ""}</dd>`
    : f.det === "session" ? `
      <dt>packets / duration</dt><dd>${(f.raw.packets || 0).toLocaleString("en-US")} · ${dur(f.raw.duration_s)}</dd>
      <dt>bytes</dt><dd>${(f.raw.client_bytes || 0).toLocaleString("en-US")} out / ${(f.raw.server_bytes || 0).toLocaleString("en-US")} in</dd>
      <dt>server</dt><dd>${esc(f.raw.sni || "no SNI")}</dd>`
    : `
      <dt>queries</dt><dd>${f.raw.queries} for ${f.raw.unique_names} unique names</dd>
      <dt>labels</dt><dd>mean ${num(f.raw.mean_subdomain_len)} chars · entropy ${num(f.raw.mean_entropy, 2)}</dd>
      <dt>record types</dt><dd>${(100 * f.raw.txt_share).toFixed(0)}% TXT/NULL/CNAME</dd>`;
  const declared = declaredLine(f.raw);
  panel.innerHTML = `<div class="panel">
    <div class="panel-head">
      <h3>${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""} · ${num(f.score)} / 100 · ${esc(f.tier)}</h3>
      ${statusBadge(f)}
    </div>
    ${declared ? `<p class="declared" role="note">${esc(declared)}</p>` : ""}
    <dl class="kv">${facts}
      ${(state.data && state.data.coverage) ? `<dt>net</dt><dd>this capture scored ${(state.data.coverage.candidates_scored || 0).toLocaleString("en-US")} candidate destination${state.data.coverage.candidates_scored === 1 ? "" : "s"} and flagged ${findings().length}</dd>` : ""}
    </dl>
    ${f.det === "beacon" ? `<h3 style="margin-top:14px">Interval histogram</h3><canvas id="hist" height="110"></canvas>
      <h3 style="margin-top:14px">Check-in timeline</h3><canvas id="time" height="70"></canvas>` : ""}
    ${bars}
    <ul class="reasons">${reasons}</ul>
    ${benign ? `<h3 style="margin-top:14px">Why the score was discounted</h3>
      <ul class="reasons discounted">${benign}</ul>` : ""}
    ${f.det === "dns" && f.raw.sample_names ? `<p class="note mono">${f.raw.sample_names.map(esc).join("<br>")}</p>` : ""}
    <div class="casebar">
      <button class="rowbtn" data-act="fp">mark false positive</button>
      <button class="rowbtn" data-act="assign">assign to me</button>
      <button class="rowbtn" data-act="close">close</button>
      <button class="rowbtn" data-act="export">${icon("export", 12)} export ticket</button>
      ${c.status !== "new" ? `<span class="case-note">${esc(c.status)}${c.owner ? " · " + esc(c.owner) : ""}${c.reason ? " · " + esc(c.reason) : ""}</span>` : ""}
    </div>
  </div>`;
  panel.querySelectorAll("button[data-act]").forEach((b) => { b.onclick = () => doAction(f, b.dataset.act); });
  if (f.det === "beacon") { drawHistogram(f.raw); drawTimeline(f.raw); }
}

function drawHistogram(b) {
  const c = $("#hist");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 110 * dpr;
  const ctx = c.getContext("2d"); ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 110, pad = 16;
  ctx.clearRect(0, 0, W, H);
  const hist = b.histogram || [];
  const max = Math.max(1, ...hist.map((h) => h.count));
  const slot = Math.min(110, (W - pad * 2) / Math.max(1, hist.length));
  const bw = Math.max(24, Math.min(64, slot - 16));
  ctx.font = "11px ui-monospace,monospace";
  hist.forEach((h, i) => {
    const x = pad + i * slot + Math.max(0, (slot - bw) / 2);
    const hgt = (H - 42) * (h.count / max);
    ctx.fillStyle = h.beats === 1 ? "#2dd4bf" : "#1f6f6a";
    ctx.fillRect(x, H - 24 - hgt, bw, hgt);
    ctx.fillStyle = "#8494a7"; ctx.fillText(h.beats + "×", x + 2, H - 8);
    ctx.fillStyle = "#dbe4ee"; ctx.fillText(String(h.count), x + 2, H - 30 - hgt);
  });
  ctx.strokeStyle = "#1f2b38"; ctx.beginPath(); ctx.moveTo(pad, H - 24); ctx.lineTo(W - pad, H - 24); ctx.stroke();
}

function drawTimeline(b) {
  const c = $("#time");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 70 * dpr;
  const ctx = c.getContext("2d"); ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 70, pad = 10;
  ctx.clearRect(0, 0, W, H);
  const pts = b.timeline || [];
  if (!pts.length) return;
  const span = Math.max(1, b.span_seconds);
  ctx.strokeStyle = "#1f2b38";
  for (let i = 0; i <= 4; i++) {
    const x = pad + (W - pad * 2) * (i / 4);
    ctx.beginPath(); ctx.moveTo(x, 12); ctx.lineTo(x, H - 16); ctx.stroke();
    ctx.fillStyle = "#6b7c8f"; ctx.font = "10px ui-monospace,monospace";
    const label = dur(span * (i / 4));
    ctx.fillText(label, Math.min(W - 30, x + 2), H - 4);
  }
  pts.forEach((t) => { ctx.fillStyle = "#2dd4bf"; ctx.fillRect(pad + (W - pad * 2) * (t / span), 16, 2, H - 36); });
}

/* ------------------------------------------------------------------ cases */
function doAction(f, act) {
  if (!f) return;
  if (act === "fp") return askReason(f);
  if (act === "assign") return setCase(f, { status: "assigned", owner: "me" });
  if (act === "close") return setCase(f, { status: "closed", owner: caseOf(f).owner || "me" });
  if (act === "export") return exportTicket(f);
}

function askReason(f) {
  const c = caseOf(f);
  openModal(`<h3>Mark false positive</h3>
    <p class="note">${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""} · score ${num(f.score)}</p>
    <textarea id="fp-reason" rows="4" placeholder="Why is this benign? e.g. Windows telemetry, NTP, backup agent…">${esc(c.reason || "")}</textarea>
    <div class="modal-actions"><button class="ghost" id="fp-cancel">cancel</button>
    <button class="primary" id="fp-save">save as false positive</button></div>`);
  $("#fp-cancel").onclick = closeModal;
  $("#fp-save").onclick = () => {
    const reason = $("#fp-reason").value.trim() || "no reason given";
    setCase(f, { status: "fp", reason, owner: "me" });
    closeModal();
  };
  $("#fp-reason").focus();
}

function renderCaseCount() {
  const el = $("#case-count");
  if (!el) return;
  const n = findings().filter((f) => caseOf(f).status !== "new").length;
  el.textContent = String(n);
}

function openDrawer() {
  renderDrawer();
  $("#drawer").classList.add("on");
  $("#drawer").setAttribute("aria-hidden", "false");
}
function closeDrawer() { $("#drawer").classList.remove("on"); $("#drawer").setAttribute("aria-hidden", "true"); }

function renderDrawer() {
  const body = $("#drawer-body");
  if (!body) return;
  const rows = findings().filter((f) => caseOf(f).status !== "new");
  if (!rows.length) { body.innerHTML = `<p class="note">No cases yet. Mark a finding false positive, assign it, or close it and it lands here.</p>`; return; }
  body.innerHTML = rows.map((f) => {
    const c = caseOf(f);
    return `<div class="case">
      <div class="case-top"><span class="score ${esc(f.tier)}">${num(f.score)}</span>
        <b>${esc(f.label)}${f.det !== "dns" ? ":" + f.port : ""}</b>${statusBadge(f)}</div>
      <div class="case-sub">${esc(f.det)} · ${esc(c.owner || "")} ${c.reason ? "· " + esc(c.reason) : ""}</div>
      <div class="case-actions">
        <button class="rowbtn" data-open="${esc(keyOf(f))}">open</button>
        <button class="rowbtn" data-reopen="${esc(keyOf(f))}">reopen</button>
        <button class="rowbtn" data-ticket="${esc(keyOf(f))}">ticket</button>
      </div></div>`;
  }).join("");
  body.querySelectorAll("[data-open]").forEach((b) => {
    b.onclick = () => {
      const f = findings().find((x) => keyOf(x) === b.dataset.open);
      if (!f) return;
      state.tab = f.det === "beacon" ? "beacons" : f.det === "session" ? "sessions" : "dns";
      closeDrawer(); renderCapture();
      const rows = visibleFindings();
      const idx = rows.findIndex((x) => keyOf(x) === b.dataset.open);
      if (idx >= 0) selectRow(idx);
    };
  });
  body.querySelectorAll("[data-reopen]").forEach((b) => {
    b.onclick = () => {
      const k = b.dataset.reopen;
      if (state.cases[k]) { delete state.cases[k]; saveCases(); renderDrawer(); renderTable(); renderDetail(); renderCaseCount(); }
    };
  });
  body.querySelectorAll("[data-ticket]").forEach((b) => {
    b.onclick = () => {
      const f = findings().find((x) => keyOf(x) === b.dataset.ticket);
      if (f) exportTicket(f);
    };
  });
}

function ticketFor(f) {
  const c = caseOf(f);
  const d = state.data;
  const lines = [
    `# BeaconHunter ticket — ${state.meta.family || state.meta.file || "capture"}`,
    "",
    `- capture: \`${d.file}\``,
    `- sha256: \`${d.sha256}\``,
    `- analysed: ${d.packets_total} packets, ${d.flows} flows, ${dur(d.duration_s)}`,
    `- detector: ${f.det}`,
    `- finding: \`${f.label}${f.det !== "dns" ? ":" + f.port : ""}\``,
    `- score: ${num(f.score)} (${f.tier})`,
    `- first seen: ${clock(f.time)}`,
    "",
    "## Evidence",
    ...(f.raw.reasons || []).map((r) => `- ${r}`),
    "",
    "## Analyst",
    `- status: ${c.status}`,
    `- owner: ${c.owner || "unassigned"}`,
    `- reason: ${c.reason || "—"}`,
    `- updated: ${c.at || "—"}`,
    "",
    "_Generated by BeaconHunter from the capture above; scores are reproducible with `python3 -m beaconhunter analyze <pcap>`._",
  ];
  return lines.join("\n");
}

function exportAnalysis() {
  const d = state.data;
  if (!d) return;
  const id = (state.meta && state.meta.id) || d.file || "capture";
  const blob = new Blob([JSON.stringify(d, null, 1)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `beaconhunter-${String(id).replace(/[^a-zA-Z0-9.-]/g, "_")}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  toast("Analysis exported", "ok");
}

function exportTicket(f) {
  const blob = new Blob([ticketFor(f)], { type: "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `beaconhunter-${(state.meta.id || "capture")}-${f.det}-${String(f.id).replace(/[^a-zA-Z0-9.-]/g, "_")}.md`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  toast("Ticket exported", "ok");
}

/* ----------------------------------------------------------------- replay */
function toggleReplay() {
  const r = state.replay;
  if (!r.active) {
    r.active = true; r.t = r.start; r.playing = true; r.last = performance.now();
    state.selected = null;
    renderTable(); renderDetail(); renderReplayUI();
    requestAnimationFrame(tick);
    return;
  }
  r.playing = !r.playing;
  if (r.playing) { r.last = performance.now(); requestAnimationFrame(tick); }
  renderReplayUI();
}

function tick(now) {
  const r = state.replay;
  if (!r.active || !r.playing) return;
  const dt = Math.min(2, (now - r.last) / 1000);
  r.last = now;
  r.t += dt * r.speed;
  if (r.t >= r.end) { r.t = r.end; r.playing = false; }
  const fire = findings().filter((f) => f.time && f.time <= r.t && f.time > r.t - dt * r.speed - 1);
  fire.forEach((f) => toast(`ALERT ${num(f.score)} · ${f.det} · ${f.label}`, f.tier === "high" ? "bad" : "warn"));
  renderTable(); renderReplayUI();
  if (r.playing) requestAnimationFrame(tick);
}

function renderReplayUI() {
  const r = state.replay;
  const fill = $("#progress-fill");
  if (!fill) return;
  const span = Math.max(1, r.end - r.start);
  fill.style.width = `${Math.min(100, 100 * (r.t - r.start) / span)}%`;
  $("#clock").textContent = r.active ? clock(r.t) : clock(r.start);
  const btn = $("#replay-btn");
  btn.textContent = r.active ? (r.playing ? "❚❚ pause" : "▶ resume") : "▶ replay";
  btn.classList.toggle("on", r.active);
}

/* ----------------------------------------------------------------- upload */
async function analyseFile(file, opts) {
  const quiet = !!(opts && opts.quiet);
  const name = file.name.replace(/[^A-Za-z0-9._-]/g, "_");
  const drop = $("#drop");
  if (!quiet) {
    drop.classList.add("on");
    drop.innerHTML = `<div class="drop-card"><b>Analysing ${esc(file.name)}</b><span id="drop-status">starting engine…</span></div>`;
  }
  const t0 = performance.now();
  const timer = setInterval(() => {
    const el = quiet ? $("#engine-pill") : $("#drop-status");
    if (!el) return;
    const secs = ((performance.now() - t0) / 1000).toFixed(0);
    // The first run in a tab loads a Python runtime and the engine bundle, and that
    // takes about a minute. Saying so is the difference between "working" and "hung".
    const phase = state.engine === "ready" ? "running the engine"
      : state.engine === "error" ? "engine failed to load"
      : "loading the engine - the first run in a tab takes about a minute";
    el.textContent = quiet ? `engine ${phase} · ${secs}s`
      : `${phase} · ${secs}s · the file never leaves this tab`;
  }, 250);
  try {
    startEngine();
    const buffer = await file.arrayBuffer();
    // Wait for the worker to finish loading Pyodide.
    while (!engine.ready && state.engine !== "error") await new Promise((res) => setTimeout(res, 200));
    if (state.engine === "error") throw new Error("engine could not load (no network for Pyodide?)");
    const res = await engineAnalyze(name, buffer);
    const data = JSON.parse(res.json);
    data.file = file.name;
    const id = "upload-" + Date.now();
    state.userCaptures.unshift({ id, name: file.name, note: `${(file.size / 1e6).toFixed(1)} MB · ${((res.ms || 0) / 1000).toFixed(1)}s in browser`, data });
    state.meta = { id, family: file.name, kind: "upload" };
    state.data = data;
    // open on the detector that actually found something, so an upload never lands on an empty tab
    const counts = tabCounts(data);
    state.tab = pickTab(counts); state.tabNote = tabNote(state.tab, counts);
    state.selected = null; state.q = ""; state.filter = "all";
    if (quiet) clearInterval(timer);
    state.provenance = "tab";
    resetReplay(); renderSidebar(); renderCapture();
    setEngine("ready", "the engine ran in this tab");
    toast(`Analysed ${file.name}: ${data.flagged_beacons} beacons, ${data.flagged_sessions} sessions, ${data.flagged_dns} DNS`, "ok");
  } catch (err) {
    if (err && err.kind === "analyse") {
      // The engine is fine and the file is not: show the file answer in the place
      // the result would have gone, not a generic failure with a reload hint.
      toast("Could not read " + file.name, "bad");
      renderUnanalysable(err.message);
      return;
    }
    toast("Analysis failed: " + err.message, "bad");
    $("#detail").innerHTML = `<div class="error">Analysis failed: ${esc(err.message)}.
      <p class="note" style="margin-top:8px">The engine runs locally; if it could not start, check that the page could download Pyodide, then try again.</p>
      <div style="margin-top:12px"><button class="ghost" id="retry-upload">load another pcap</button></div></div>`;
    const b = $("#retry-upload");
    if (b) b.onclick = () => $("#file-input").click();
  } finally {
    clearInterval(timer);
    drop.classList.remove("on");
    drop.innerHTML = `<div class="drop-card"><b>Drop a pcap</b><span>analysed locally with Pyodide</span></div>`;
  }
}

/* -------------------------------------------------------------- overlays */
function toast(msg, kind) {
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.classList.add("out"), 4200);
  setTimeout(() => el.remove(), 5200);
}

function openModal(html) { $("#modal-card").innerHTML = html; $("#modal").classList.add("on"); $("#modal").setAttribute("aria-hidden", "false"); }
function closeModal() { $("#modal").classList.remove("on"); $("#modal").setAttribute("aria-hidden", "true"); }

const HELP = [
  ["L", "load a pcap"], ["/", "search findings"], ["j / k", "next / previous finding"],
  ["1 – 4", "switch tab"], ["F", "mark false positive"], ["A", "assign to me"],
  ["C", "close case"], ["E", "export ticket"], ["R", "start / pause replay"],
  ["T", "open cases"], ["?", "this help"], ["Esc", "close overlay"],
];
function toggleHelp(force) {
  const el = $("#help");
  const on = force != null ? force : !el.classList.contains("on");
  el.innerHTML = `<div class="help-card"><h3>Keyboard</h3><dl>${HELP.map(([k, v]) => `<dt><kbd>${k}</kbd></dt><dd>${v}</dd>`).join("")}</dl>
    <p class="note">Replay runs the alert timeline of the loaded capture at the selected speed. Uploads run the real Python engine in a Web Worker.</p></div>`;
  el.classList.toggle("on", on);
  el.setAttribute("aria-hidden", on ? "false" : "true");
}

function currentFinding() {
  const rows = visibleFindings();
  return rows[state.selected == null ? 0 : state.selected];
}

document.addEventListener("keydown", (e) => {
  const typing = /input|textarea|select/i.test((e.target.tagName || "")) || e.target.isContentEditable;
  if (e.key === "Escape") { closeModal(); closeDrawer(); toggleHelp(false); return; }
  if (typing) return;
  const k = e.key;
  if (k === "?") { toggleHelp(); return; }
  if (k === "/") { e.preventDefault(); const s = $("#search"); if (s) s.focus(); return; }
  if (k === "l" || k === "L") { $("#file-input").click(); return; }
  if (k === "r" || k === "R") { toggleReplay(); return; }
  if (k === "t" || k === "T") { openDrawer(); return; }
  if (["1", "2", "3", "4"].includes(k)) { setTab(["beacons", "sessions", "dns", "tls"][Number(k) - 1]); return; }
  const f = currentFinding();
  if (!f) return;
  if (k === "j" || k === "k") {
    const rows = visibleFindings();
    const i = state.selected == null ? 0 : state.selected;
    const n = Math.min(rows.length - 1, Math.max(0, i + (k === "j" ? 1 : -1)));
    selectRow(n);
  }
  if (k === "f" || k === "F") askReason(f);
  if (k === "a" || k === "A") setCase(f, { status: "assigned", owner: "me" });
  if (k === "c" || k === "C") setCase(f, { status: "closed", owner: caseOf(f).owner || "me" });
  if (k === "e" || k === "E") exportTicket(f);
});

$("#decl-btn").onclick = () => $("#decl-input").click();
$("#decl-input").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    await useDeclarations(parseDeclarations(await file.text(), file.name), $("#decl-remember").checked);
    toast("declarations read from " + file.name, "ok");
  } catch (err) {
    toast("declarations file: " + err.message, "bad");
  }
  e.target.value = "";
};
$("#decl-example").onclick = async () => {
  try {
    const res = await fetch(DECL_EXAMPLE, { cache: "no-cache" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    await useDeclarations(parseDeclarations(await res.text(), DECL_EXAMPLE), $("#decl-remember").checked);
  } catch (err) {
    toast("example declarations: " + err.message, "bad");
  }
};
$("#decl-remember").onchange = (e) => {
  if (!state.declared || !state.declared.entries.length) return;
  useDeclarations({ entries: state.declared.entries, source: state.declared.source }, e.target.checked);
};
$("#load-btn").onclick = () => $("#file-input").click();
async function loadSampleCapture(opts) {
  const name = "dns-tunnel-iodine.pcap";
  try {
    const res = await fetch("captures/" + name, { cache: "no-cache" });
    if (!res.ok) throw new Error(name + " -> " + res.status);
    const buf = await res.arrayBuffer();
    await analyseFile(new File([buf], name, { type: "application/vnd.tcpdump.pcap" }), opts);
  } catch (err) {
    toast("Sample capture not available: " + err.message, "bad");
  }
}
const sampleBtn = $("#sample-btn");
if (sampleBtn) sampleBtn.onclick = () => loadSampleCapture();
// ?sample is handled inside boot(), after the API path is resolved: it opens the
// published result first and then runs the engine quietly underneath it. Starting a
// second, loud run from here is how the demo ended up with an overlay covering the
// result it had just shown.
$("#help-btn").onclick = () => toggleHelp();
$("#drawer-close").onclick = closeDrawer;
$("#file-input").onchange = (e) => { if (e.target.files[0]) analyseFile(e.target.files[0]); };
$("#engine-pill").onclick = () => { if (!engine.ready && !engine.loading) startEngine(); };
$("#modal").onclick = (e) => { if (e.target.id === "modal") closeModal(); };
["dragenter", "dragover"].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); $("#drop").classList.add("on"); }));
document.addEventListener("dragleave", (e) => { if (e.relatedTarget === null) $("#drop").classList.remove("on"); });
document.addEventListener("drop", (e) => {
  e.preventDefault();
  if (e.dataTransfer.files && e.dataTransfer.files[0]) analyseFile(e.dataTransfer.files[0]);
  else $("#drop").classList.remove("on");
});
window.addEventListener("resize", () => { if (state.data && state.tab === "beacons") renderDetail(); });


/* ---------------------------------------------------------------- overview */
function renderOverview(wrap) {
  const ev = state.eval;
  if (!ev) {
    wrap.innerHTML = `<div class="state">${icon("alert", 26)}<h3>No evaluation data</h3><p>This build has no results/eval.json next to it.</p></div>`;
    return;
  }
  wrap.innerHTML = `<div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/precision-recall.svg"><img class="chart" src="charts/precision-recall.svg" alt="Precision and recall for the beacon, session and DNS detectors on the 18-capture corpus"></div></picture>
    <div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/threshold-sweep.svg"><img class="chart" src="charts/threshold-sweep.svg" alt="Precision and recall as the beacon threshold moves from 40 to 90"></div></picture>
    <div class="panel"><picture><source media="(max-width:760px)" srcset="charts/mobile/per-capture.svg"><img class="chart" src="charts/per-capture.svg" alt="Labelled C2 endpoints per capture and whether either detector flagged them"></div></picture>
    <div class="panel"><h3>${icon("overview", 15)} Corpus in this build</h3>
      <div class="stats" id="ov-stats"></div>
      <p class="note">Capture counts from results/index.json, scores from results/captures/, precision and recall from results/eval.json. The figures are drawn from those same files by scripts/charts.py, so the pictures and the tables cannot drift. Narrow screens get a compact variant of each figure with shorter labels, not a sideways scroll.</p></div>
    <div class="panel"><h3>${icon("case", 15)} How a capture becomes a finding</h3>
      <picture><source media="(max-width:760px)" srcset="charts/mobile/pipeline.svg"><img class="chart" src="charts/pipeline.svg" alt="Pipeline: pcap reader, packet parser, flow builder, four detectors, scoring, then CLI, console, evaluation and CI gate"></picture>
      <p class="note">Same engine in the CLI and in this page: the browser runs beaconhunter/ through Pyodide, no server involved.</p></div>`;
  const caps = state.captures || [];
  const sum = (k) => caps.reduce((a, c) => a + (c[k] || 0), 0);
  const kinds = caps.reduce((a, c) => { a[c.kind] = (a[c.kind] || 0) + 1; return a; }, {});
  const cells = [
    ["captures", caps.length],
    ["malware traffic", kinds.malware || 0],
    ["benign", kinds.benign || 0],
    ["DNS tunnel", kinds.dnstunnel || 0],
    ["packets", sum("packets").toLocaleString("en-US")],
    ["flows", sum("flows").toLocaleString("en-US")],
  ];
  const el = document.querySelector("#ov-stats");
  if (el) el.innerHTML = cells.map(([k, v]) => `<div><b>${v}</b><span>${k}</span></div>`).join("");
}

boot();


/* ------------------------------------------------------------ detector lab */
const LAB_EXAMPLE = {
  name: "smb-from-a-new-host",
  description: "A host contacting SMB on 445 with a repeatable interval is worth a look.",
  severity: "medium",
  match: "all",
  conditions: [
    { field: "server_port", op: "eq", value: 445 },
    { field: "events", op: "gte", value: 4 },
  ],
};

function labSpec() {
  const box = document.querySelector("#lab-spec");
  if (!box) return null;
  try {
    return JSON.parse(box.value);
  } catch (err) {
    labSay("That is not valid JSON: " + err.message);
    return null;
  }
}

function labSay(text) {
  const out = document.querySelector("#lab-out");
  if (out) out.textContent = text;
}

function labAsk(action, spec) {
  return new Promise((resolve) => {
    if (!engine.worker || !engine.ready) {
      labSay("The engine is still starting. Load a capture first: the rule runs on the capture in this tab.");
      resolve(null);
      return;
    }
    const handler = (e) => {
      const m = e.data || {};
      if (m.type !== "detector") return;
      engine.worker.removeEventListener("message", handler);
      resolve(m.result);
    };
    engine.worker.addEventListener("message", handler);
    engine.worker.postMessage({ type: "detector", action, spec });
  });
}

function labRender(result) {
  if (!result) return;
  if (result.problems && result.problems.length) {
    labSay("Refused by the validator:\n" + result.problems.map((p) => "  - " + p).join("\n"));
    return;
  }
  if (typeof result.matches === "number" && result.hits) {
    const absent = result.absent || [];
    const lines = result.hits.slice(0, 8).map((h) =>
      `  ${(h.score ?? 0).toFixed(1)}  ${h.client || ""} -> ${h.server || ""}:${h.server_port || ""}  ${h.method || ""}`);
    // A rule can name a real field this capture's rows never carry - a DNS row has
    // no server_port - and then it cannot match, which is a different answer from
    // "nothing here". Say which one it is.
    const head = absent.length
      ? `Valid, but no row in this capture carries ${absent.join(", ")}, so the rule cannot match here.`
      : `Valid. ${result.matches} match(es) in this capture.`;
    labSay(head + "\n" + lines.join("\n"));
    return;
  }
  labSay("Valid: the engine knows every field and operator in this rule." + (result.note ? " " + result.note + "." : ""));
}

function labBoot() {
  const box = document.querySelector("#lab-spec");
  if (!box) return;
  box.value = JSON.stringify(LAB_EXAMPLE, null, 1);
  const validate = document.querySelector("#lab-validate");
  const run = document.querySelector("#lab-run");
  const download = document.querySelector("#lab-download");
  if (validate) validate.addEventListener("click", async () => {
    const spec = labSpec();
    if (spec) labRender(await labAsk("validate", spec));
  });
  if (run) run.addEventListener("click", async () => {
    const spec = labSpec();
    if (spec) labRender(await labAsk("run", spec));
  });
  if (download) download.addEventListener("click", () => {
    const spec = labSpec();
    if (!spec) return;
    const name = (spec.name || "detector") + ".json";
    const blob = new Blob([JSON.stringify(spec, null, 1) + "\n"], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    URL.revokeObjectURL(link.href);
    labSay(`Downloaded ${name}.\n\nCommit it with:\n  git add detectors/${name} && git commit -m 'feat(detectors): add ${spec.name || "detector"}'`);
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", labBoot);
} else {
  labBoot();
}
