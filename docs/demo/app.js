const state = { captures: [], eval: null, current: null, data: null, tab: "beacons", selected: null };

const $ = (sel) => document.querySelector(sel);
const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function dur(s) {
  if (s == null) return "–";
  if (s < 120) return s.toFixed(0) + "s";
  if (s < 7200) return (s / 60).toFixed(0) + "m";
  if (s < 172800) return (s / 3600).toFixed(1) + "h";
  return (s / 86400).toFixed(1) + "d";
}
const num = (v, d = 1) => (v == null ? "–" : Number(v).toFixed(d));

const API = { index: "/api/index.json", eval: "/api/eval.json", capture: (id) => `/api/capture/${id}.json`, upload: true };

async function resolveApi() {
  try {
    const probe = await fetch("/api/index.json");
    if (probe.ok) return;
  } catch (e) { /* static build */ }
  API.index = "index.json";
  API.eval = "eval.json";
  API.capture = (id) => `captures/${id}.json`;
  API.upload = false;
  const btn = $("#upload-btn");
  if (btn) btn.style.display = "none";
}

async function boot() {
  await resolveApi();
  const [index, ev] = await Promise.all([
    fetch(API.index).then((r) => r.json()).catch(() => ({ captures: [] })),
    fetch(API.eval).then((r) => r.json()).catch(() => null),
  ]);
  state.captures = index.captures || [];
  state.eval = ev;
  renderCorpus();
  renderList();
  const hash = location.hash.replace(/^#\/?/, "").split("/");
  if (hash.length >= 2 && state.captures.some((c) => c.id === hash[1])) {
    await selectCapture(hash[1]);
    if (hash[2]) { state.tab = hash[2]; document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x.dataset.tab === state.tab)); renderTab(); }
    if (hash[3]) { const tr = document.querySelector(`#tab-body tbody tr[data-i="${hash[3]}"]`); if (tr) tr.click(); }
    return;
  }
  if (state.captures.length) {
    const best = [...state.captures].sort((a, b) =>
      (b.flagged_beacons + b.flagged_sessions + b.flagged_dns) - (a.flagged_beacons + a.flagged_sessions + a.flagged_dns)
      || b.top_score - a.top_score)[0];
    selectCapture((best || state.captures[0]).id);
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
  $("#foot-stats").textContent =
    `measured on ${state.captures.length} public captures · beacon precision ${c.precision} / recall ${c.recall} · session precision ${ev.sessions.precision} / recall ${ev.sessions.recall}`;
}

function renderList() {
  const ul = $("#capture-list");
  ul.innerHTML = "";
  for (const cap of state.captures) {
    const li = document.createElement("li");
    li.dataset.id = cap.id;
    const flags = cap.flagged_beacons + cap.flagged_sessions;
    li.innerHTML = `<div class="cap-top"><span class="cap-name">${esc(cap.family || cap.file)}</span>
      <span class="badge ${esc(cap.kind)}">${esc(cap.kind)}</span></div>
      <div class="cap-sub">${esc(dur(cap.duration_s))} · ${cap.flows.toLocaleString()} flows · ${flags} flagged</div>`;
    li.onclick = () => selectCapture(cap.id);
    ul.appendChild(li);
  }
}

async function selectCapture(id) {
  document.querySelectorAll("#capture-list li").forEach((li) => li.classList.toggle("active", li.dataset.id === id));
  const meta = state.captures.find((c) => c.id === id);
  const data = await fetch(API.capture(id)).then((r) => r.json());
  state.current = meta;
  state.data = data;
  state.tab = "beacons";
  state.selected = null;
  renderCapture();
}

function renderCapture() {
  const d = state.data;
  const meta = state.current || {};
  const el = $("#detail");
  const beacons = (d.beacons || []).filter((b) => b.score >= 45);
  const sessions = (d.sessions || []).filter((s) => s.score >= 50);
  const tunnels = (d.dns_tunnels || []).filter((t) => t.score >= 45);
  el.innerHTML = `
    <div class="detail-head">
      <div>
        <h2>${esc(meta.family || d.file)}</h2>
        <div class="file">${esc(d.file)}</div>
      </div>
      <span class="badge ${esc(meta.kind || "malware")}">${esc(meta.kind || "")}</span>
    </div>
    <div class="chips">
      <span class="chip">packets <b>${(d.packets_total || 0).toLocaleString()}</b></span>
      <span class="chip">flows <b>${(d.flows || 0).toLocaleString()}</b></span>
      <span class="chip">duration <b>${dur(d.duration_s)}</b></span>
      <span class="chip">hosts <b>${esc((d.monitored_hosts || []).join(", ") || "–")}</b></span>
      <span class="chip">sha256 <b>${esc((d.sha256 || "").slice(0, 12))}…</b></span>
      ${verdictChip(meta.id)}
    </div>
    <div class="tabs">
      <button data-tab="beacons" class="active">Beacons <span class="mono">${beacons.length}</span></button>
      <button data-tab="sessions">Sessions <span class="mono">${sessions.length}</span></button>
      <button data-tab="dns">DNS tunnels <span class="mono">${tunnels.length}</span></button>
      <button data-tab="tls">TLS / JA3 <span class="mono">${(d.ja3 || []).length}</span></button>
    </div>
    <div id="tab-body"></div>`;
  el.querySelectorAll(".tabs button").forEach((b) => {
    b.onclick = () => {
      state.tab = b.dataset.tab;
      state.selected = null;
      el.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
      renderTab();
    };
  });
  renderTab();
}

function verdictChip(id) {
  const eps = ((state.eval && state.eval.combined && state.eval.combined.endpoints) || []).filter((e) => e.capture === id);
  if (!eps.length) return `<span class="chip">labelled C2 <b>none expected</b></span>`;
  const hit = eps.filter((e) => e.detected).length;
  const cls = hit === eps.length ? "score high" : hit ? "score medium" : "score low";
  return `<span class="chip">labelled C2 <b class="${cls}" style="padding:1px 6px">${hit}/${eps.length}</b> detected</span>`;
}

function renderTab() {
  const d = state.data;
  const body = $("#tab-body");
  if (state.tab === "beacons") {
    const rows = (d.beacons || []).filter((b) => b.score >= 45);
    if (!rows.length) {
      body.innerHTML = `<p class="note">No flow in this capture shows a defensible periodic pattern. Beacon detection needs repeated, evenly spaced check-ins; an interactive RAT session can be real C2 and still not look periodic.</p>`;
      return;
    }
    body.innerHTML = `<table><thead><tr>
      <th>score</th><th>client → server</th><th>port</th><th>method</th><th>events</th>
      <th>interval</th><th>jitter</th><th>context</th></tr></thead><tbody>
      ${rows.map((b, i) => `<tr data-i="${i}" class="${state.selected === i ? "sel" : ""}">
        <td><span class="score ${esc(b.tier)}">${num(b.score)}</span></td>
        <td class="mono">${esc(b.client)} → ${esc(b.server)}</td>
        <td class="mono">${b.server_port}</td>
        <td>${esc(b.method)}</td>
        <td class="mono">${b.events}</td>
        <td class="mono">${num(b.interval_median, 2)}s</td>
        <td class="mono">${num(b.jitter_pct)}%</td>
        <td>${esc(b.sni || (b.asn && b.asn.org) || "")}</td></tr>`).join("")}
      </tbody></table><div id="beacon-detail"></div>`;
    body.querySelectorAll("tbody tr").forEach((tr) => {
      tr.onclick = () => {
        state.selected = Number(tr.dataset.i);
        body.querySelectorAll("tbody tr").forEach((x) => x.classList.toggle("sel", x === tr));
        renderBeaconDetail(rows[state.selected]);
      };
    });
    if (rows[0]) renderBeaconDetail(rows[state.selected == null ? 0 : state.selected]);
    return;
  }
  if (state.tab === "sessions") {
    const rows = (d.sessions || []).filter((s) => s.score >= 50);
    body.innerHTML = rows.length ? `<table><thead><tr><th>score</th><th>client → server</th><th>port</th>
      <th>packets</th><th>duration</th><th>why it scored</th></tr></thead><tbody>
      ${rows.map((s) => `<tr><td><span class="score ${esc(s.tier)}">${num(s.score)}</span></td>
        <td class="mono">${esc(s.client)} → ${esc(s.server)}</td><td class="mono">${s.server_port}</td>
        <td class="mono">${s.packets.toLocaleString()}</td><td class="mono">${dur(s.duration_s)}</td>
        <td>${esc((s.reasons || []).slice(0, 3).join("; "))}</td></tr>`).join("")}
      </tbody></table>` : `<p class="note">No sustained sessions above the threshold.</p>`;
    return;
  }
  if (state.tab === "dns") {
    const rows = (d.dns_tunnels || []).filter((t) => t.score >= 45);
    body.innerHTML = rows.length ? `<table><thead><tr><th>score</th><th>client</th><th>domain</th>
      <th>queries</th><th>unique</th><th>mean label</th><th>entropy</th><th>TXT share</th></tr></thead><tbody>
      ${rows.map((t) => `<tr><td><span class="score ${esc(t.tier)}">${num(t.score)}</span></td>
        <td class="mono">${esc(t.client)}</td><td class="mono">${esc(t.domain)}</td>
        <td class="mono">${t.queries}</td><td class="mono">${t.unique_names}</td>
        <td class="mono">${num(t.mean_subdomain_len)}</td><td class="mono">${num(t.mean_entropy, 2)}</td>
        <td class="mono">${(100 * t.txt_share).toFixed(0)}%</td></tr>`).join("")}
      </tbody></table><div class="panel"><h3>Sample names</h3><div class="mono" style="font-size:12px;color:#9fb0c3">
      ${rows[0].sample_names.map(esc).join("<br>")}</div></div>`
      : `<p class="note">No DNS tunnel candidates above the threshold in this capture.</p>`;
    return;
  }
  const ja3 = d.ja3 || [];
  body.innerHTML = ja3.length ? `<table><thead><tr><th>JA3</th><th>flows</th><th>SNI seen</th><th>intel</th></tr></thead><tbody>
    ${ja3.map((j) => `<tr><td class="mono">${esc(j.ja3)}</td><td class="mono">${j.count}</td>
      <td>${esc((j.snis || []).join(", ") || "–")}</td>
      <td>${j.blocklisted ? '<span class="score high">blocklisted</span>' : "–"}</td></tr>`).join("")}
    </tbody></table><p class="note">JA3 is computed from each ClientHello. Chrome randomises extension order per connection, so the same browser produces many different JA3 values; treat a single fingerprint as weak evidence and the blocklist match as strong.</p>`
    : `<p class="note">No TLS ClientHello was parsed in this capture.</p>`;
}

function renderBeaconDetail(b) {
  const el = $("#beacon-detail");
  if (!el || !b) return;
  const comp = b.components || {};
  const bars = ["regularity", "volume", "payload", "rarity", "anomaly"].map((k) =>
    `<div class="bar"><span>${k}</span><i class="${comp[k] < 0.4 ? "low" : ""}" style="width:${Math.round((comp[k] || 0) * 100)}%"></i><span>${num(comp[k], 2)}</span></div>`).join("");
  el.innerHTML = `<div class="panel">
    <h3>${esc(b.client)} → ${esc(b.server)}:${b.server_port} · ${num(b.score)} / 100 · ${esc(b.tier)}</h3>
    <dl class="kv">
      <dt>interval</dt><dd>${num(b.interval_median, 2)} s</dd>
      <dt>jitter</dt><dd>${num(b.jitter_pct)} %</dd>
      <dt>events / span</dt><dd>${b.events} over ${dur(b.span_seconds)}</dd>
      <dt>on-beat gaps</dt><dd>${(100 * b.beat_coverage).toFixed(0)} %</dd>
      <dt>method</dt><dd>${esc(b.method)}${b.sessions > 1 ? " · " + b.sessions + " sessions" : ""}</dd>
      <dt>server</dt><dd>${esc(b.sni || "no SNI")}${b.asn && b.asn.asn ? " · AS" + b.asn.asn + " " + esc(b.asn.org || "") : ""}</dd>
    </dl>
    <h3 style="margin-top:14px">Interval histogram</h3>
    <canvas id="hist" height="120"></canvas>
    <h3 style="margin-top:14px">Check-in timeline</h3>
    <canvas id="time" height="80"></canvas>
    <div class="bars">${bars}</div>
    <ul class="reasons">${(b.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
  </div>`;
  drawHistogram(b);
  drawTimeline(b);
}

function drawHistogram(b) {
  const c = $("#hist");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 120 * dpr;
  const ctx = c.getContext("2d");
  ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 120, pad = 18;
  ctx.clearRect(0, 0, W, H);
  const hist = b.histogram || [];
  const max = Math.max(1, ...hist.map((h) => h.count));
  const slot = Math.min(120, (W - pad * 2) / Math.max(1, hist.length));
  const bw = Math.max(26, Math.min(72, slot - 14));
  ctx.font = "11px ui-monospace,monospace";
  hist.forEach((h, i) => {
    const x = pad + i * slot + Math.max(0, (slot - bw) / 2);
    const hgt = (H - 40) * (h.count / max);
    ctx.fillStyle = h.beats === 1 ? "#2dd4bf" : "#1f6f6a";
    ctx.fillRect(x, H - 22 - hgt, bw, hgt);
    ctx.fillStyle = "#8494a7";
    ctx.fillText(h.beats + "x", x + 2, H - 6);
    ctx.fillStyle = "#dbe4ee";
    ctx.fillText(String(h.count), x + 2, H - 28 - hgt);
  });
  ctx.strokeStyle = "#1f2b38";
  ctx.beginPath(); ctx.moveTo(pad, H - 22); ctx.lineTo(W - pad, H - 22); ctx.stroke();
}

function drawTimeline(b) {
  const c = $("#time");
  if (!c) return;
  const dpr = window.devicePixelRatio || 1;
  c.width = c.clientWidth * dpr; c.height = 80 * dpr;
  const ctx = c.getContext("2d");
  ctx.scale(dpr, dpr);
  const W = c.clientWidth, H = 80;
  ctx.clearRect(0, 0, W, H);
  const pts = b.timeline || [];
  if (!pts.length) return;
  const span = Math.max(1, b.span_seconds);
  ctx.strokeStyle = "#1f2b38";
  for (let i = 0; i <= 4; i++) {
    const x = 8 + (W - 16) * (i / 4);
    ctx.beginPath(); ctx.moveTo(x, 14); ctx.lineTo(x, H - 18); ctx.stroke();
    ctx.fillStyle = "#6b7c8f"; ctx.font = "10px ui-monospace,monospace";
    ctx.fillText(dur(span * (i / 4)), x + 2, H - 6);
  }
  pts.forEach((t) => {
    const x = 8 + (W - 16) * (t / span);
    ctx.fillStyle = "#2dd4bf";
    ctx.fillRect(x, 18, 2, H - 40);
  });
}

async function analyseFile(file) {
  const drop = $("#drop");
  drop.classList.add("on");
  drop.firstElementChild.textContent = "Analysing " + file.name + " …";
  try {
    const res = await fetch("/api/analyze", { method: "POST", headers: { "X-Filename": file.name }, body: file });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    state.current = { id: "upload", kind: "malware", family: file.name };
    state.data = data;
    state.tab = "beacons";
    state.selected = null;
    document.querySelectorAll("#capture-list li").forEach((li) => li.classList.remove("active"));
    renderCapture();
  } catch (err) {
    alert("Analysis failed: " + err.message);
  } finally {
    drop.classList.remove("on");
    drop.firstElementChild.textContent = "Drop a pcap to analyse locally";
  }
}

$("#upload-btn").onclick = () => $("#file-input").click();
$("#file-input").onchange = (e) => { if (e.target.files[0]) analyseFile(e.target.files[0]); };
["dragenter", "dragover"].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); $("#drop").classList.add("on"); }));
["dragleave", "drop"].forEach((ev) => document.addEventListener(ev, (e) => {
  e.preventDefault();
  if (ev === "drop" && e.dataTransfer.files[0]) analyseFile(e.dataTransfer.files[0]);
  else $("#drop").classList.remove("on");
}));
window.addEventListener("resize", () => { if (state.data) renderTab(); });
boot();
