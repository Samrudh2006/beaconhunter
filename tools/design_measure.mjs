// Read the three design items off the served pages the way the standard defines them: computed
// styles in a real browser after load, not the stylesheet. Node + puppeteer-core against the
// system Chrome, so nothing is installed into the page and nothing is mocked.
//
//   node tools/design_measure.mjs [--root DIR] [--json OUT]
//
// Items, from soc-suite docs/land-gate-handoff.md at e94967e:
//   grid    every section is twelve resolved tracks at 1440 and one at 390, read from the
//           computed grid-template-columns
//   webgl   a static SVG paints first, the canvas is laid over it and fades in only after a frame
//           drew; a refused context or reduced motion leaves the static frame in place
//   scroll  a bar whose own progress carries the reading position - scaleX or width - at
//           0.2/0.4/0.6/0.8/1.0 across a five-step sweep
//
// The page is served over http from the directory, because file:// gives different layout
// behaviour for some features and the measurement must match what a reader loads.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";

const args = process.argv.slice(2);
const rootArg = args.indexOf("--root");
const ROOT = path.resolve(rootArg >= 0 ? args[rootArg + 1] : "docs");
const jsonArg = args.indexOf("--json");
const JSON_OUT = jsonArg >= 0 ? args[jsonArg + 1] : "";
const PAGES = ["index.html", "facts.html", "demo/index.html"];
const SIZES = [
  { name: "1440x900", width: 1440, height: 900 },
  { name: "390x844", width: 390, height: 844 },
];

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".zip": "application/zip",
  ".txt": "text/plain; charset=utf-8",
};

function serve(root) {
  const server = http.createServer((req, res) => {
    const clean = decodeURIComponent(req.url.split("?")[0]);
    let file = path.join(root, clean === "/" ? "index.html" : clean);
    if (!file.startsWith(root)) {
      res.writeHead(403).end();
      return;
    }
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
    if (!fs.existsSync(file)) {
      res.writeHead(404).end("not found");
      return;
    }
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

// Runs in the page. Everything here is a computed value, so the answer cannot come from reading
// the stylesheet and believing it.
function readGrid() {
  const tracks = (value) => {
    const parts = (value || "").trim().split(/\s+/).filter((t) => t && t !== "[");
    // "none" means no grid at all: zero resolved tracks, not one.
    return value === "none" ? 0 : parts.length;
  };
  const sections = [...document.querySelectorAll("section")];
  const rows = sections.map((section) => {
    const style = getComputedStyle(section);
    const body = section.querySelector(":scope > *:not(h2):not(.label)");
    const bodyStyle = body ? getComputedStyle(body) : null;
    // The handoff's grid item is not only twelve tracks: each block names its span, so a table
    // runs full width while prose stops at eight columns. Twelve tracks with every block on
    // "auto" satisfies a track count and satisfies nothing a reader sees, so the span is read
    // from the computed grid-column of each block, not from the stylesheet.
    const blocks = [...section.children].map((el) => {
      const computed = getComputedStyle(el);
      const start = computed.gridColumnStart;
      const end = computed.gridColumnEnd;
      const named = !(start === "auto" && end === "auto");
      const span = named && end !== "auto" && start !== "auto"
        ? Number(end) - Number(start) : null;
      return { tag: el.tagName.toLowerCase(), named, start, end, span };
    });
    return {
      id: section.id || section.className || "(unnamed)",
      display: style.display,
      tracks: style.display.includes("grid") ? tracks(style.gridTemplateColumns) : 0,
      columns: style.gridTemplateColumns,
      bodyTracks: bodyStyle && bodyStyle.display.includes("grid") ? tracks(bodyStyle.gridTemplateColumns) : null,
      blocks: blocks.length,
      namedSpans: blocks.filter((b) => b.named).length,
      fullWidth: blocks.filter((b) => b.named && (b.span === 12 || b.end === "-1")).length,
      proseBounded: blocks.filter((b) => b.named && b.span !== null && b.span <= 8).length,
    };
  });
  return {
    sections: rows.length,
    twelve: rows.filter((r) => r.tracks === 12).length,
    one: rows.filter((r) => r.tracks === 1).length,
    notGrid: rows.filter((r) => r.display !== "grid").length,
    everyBlockSpanned: rows.filter((r) => r.blocks > 0 && r.namedSpans === r.blocks).length,
    rows,
  };
}

function readWebgl() {
  const canvases = [...document.querySelectorAll("canvas")];
  return canvases.map((canvas) => {
    const rect = canvas.getBoundingClientRect();
    const style = getComputedStyle(canvas);
    const svg = canvas.previousElementSibling && canvas.previousElementSibling.tagName === "svg"
      ? canvas.previousElementSibling : null;
    return {
      width: Math.round(rect.width),
      height: Math.round(rect.height),
      opacity: style.opacity,
      visible: style.visibility !== "hidden" && style.display !== "none",
      staticSvgBefore: Boolean(svg),
      svgRects: svg ? svg.querySelectorAll("rect,circle,path,line").length : 0,
      context: canvas.getContext ? Boolean(canvas.getContext("webgl2") || canvas.getContext("webgl")) : false,
    };
  });
}

function readScrollBar() {
  // The bar is whatever element the page declares as its reading position; take the widest
  // element fixed to the top with a transform or a width that changes with scroll.
  const candidates = [...document.querySelectorAll("body *")].filter((el) => {
    const style = getComputedStyle(el);
    return style.position === "fixed" && parseFloat(style.height) > 0 && parseFloat(style.height) <= 12;
  });
  return candidates.map((el) => {
    const style = getComputedStyle(el);
    return {
      tag: el.tagName,
      cls: el.className || "",
      scaleX: style.transform === "none" ? 1 : (style.transform.match(/matrix\(([^)]+)\)/)?.[1].split(",")[0] ?? "?"),
      width: style.width,
      declared: el.dataset.scrollBar !== undefined || /progress|scroll/i.test(el.className || ""),
    };
  });
}

async function measure(browser, base, page, size) {
  const tab = await browser.newPage();
  await tab.setViewport({ width: size.width, height: size.height, deviceScaleFactor: 1 });
  await tab.goto(`${base}/${page}`, { waitUntil: "load", timeout: 30000 });
  await new Promise((r) => setTimeout(r, 600)); // let a hero fade-in and any rAF settle
  const grid = await tab.evaluate(readGrid);
  const webgl = await tab.evaluate(readWebgl);
  const bars = await tab.evaluate(readScrollBar);

  // The scroll sweep: five positions, and the bar's own progress value at each.
  const sweep = [];
  const total = await tab.evaluate(() => document.documentElement.scrollHeight - innerHeight);
  for (const fraction of [0.2, 0.4, 0.6, 0.8, 1.0]) {
    await tab.evaluate((y) => window.scrollTo(0, y), Math.round(total * fraction));
    await new Promise((r) => setTimeout(r, 250));
    const reading = await tab.evaluate((f) => {
      const bars = [...document.querySelectorAll("body *")].filter((el) => {
        const style = getComputedStyle(el);
        return style.position === "fixed" && parseFloat(style.height) > 0 && parseFloat(style.height) <= 12;
      });
      // A reveal counts when an element's own computed opacity or transform differs from the
      // previous position: the standard's corrected acceptance, which counts a bar whose width
      // carries progress and a reveal that fires and stays revealed, not only a continuous 0-1.
      const fingerprint = new Map();
      for (const el of document.querySelectorAll("body *")) {
        const style = getComputedStyle(el);
        if (style.opacity === "0" && style.transform === "none") continue;
        fingerprint.set(el, `${style.opacity}|${style.transform}`);
      }
      window.__bhFingerprint = window.__bhFingerprint || new Map();
      const moved = [];
      for (const [el, value] of fingerprint) {
        const before = window.__bhFingerprint.get(el);
        if (before !== undefined && before !== value) {
          moved.push(`${el.tagName}${el.id ? "#" + el.id : ""}${el.className ? "." + String(el.className).split(" ")[0] : ""}`);
        }
        window.__bhFingerprint.set(el, value);
      }
      return {
        fraction: f,
        scrollY: Math.round(scrollY),
        moved: moved.slice(0, 8),
        movedCount: moved.length,
        bars: bars.map((el) => {
          const style = getComputedStyle(el);
          const scale = style.transform === "none" ? 1
            : Number(style.transform.match(/matrix\(([^)]+)\)/)?.[1].split(",")[0]);
          return { scaleX: Number(scale.toFixed(3)), width: style.width };
        }),
      };
    }, fraction);
    sweep.push(reading);
  }
  await tab.close();
  return { page, size: size.name, grid, webgl, bars, sweep };
}

const server = await serve(ROOT);
const base = `http://127.0.0.1:${server.address().port}`;
const browser = await puppeteer.launch({
  executablePath: "/usr/bin/google-chrome",
  headless: "new",
  args: ["--no-sandbox", "--disable-dev-shm-usage", "--use-gl=swiftshader", "--enable-unsafe-swiftshader"],
});
const out = [];
for (const page of PAGES) {
  if (!fs.existsSync(path.join(ROOT, page))) continue;
  for (const size of SIZES) out.push(await measure(browser, base, page, size));
}
await browser.close();
server.close();

const report = { root: ROOT, measured: new Date().toISOString(), pages: out };
if (JSON_OUT) fs.writeFileSync(JSON_OUT, JSON.stringify(report, null, 1) + "\n");
for (const row of out) {
  const sweep = row.sweep.map((s) => s.bars.map((b) => b.scaleX).join("/") || "-").join(" ");
  const reveals = row.sweep.map((s) => s.movedCount).join(",");
  console.log(`${row.page} ${row.size}: grid ${row.grid.twelve}/${row.grid.sections} sections at 12 tracks, ` +
    `${row.grid.one} at 1, ${row.grid.notGrid} not grid, ${row.grid.everyBlockSpanned} with every block spanned; canvas ${row.webgl.length}` +
    `${row.webgl.length ? ` (${row.webgl.map((c) => `${c.width}x${c.height} svg-first=${c.staticSvgBefore} ctx=${c.context}`).join("; ")})` : ""}; ` +
    `scroll bars ${row.bars.length}, sweep ${sweep}, elements that changed ${reveals}`);
}
