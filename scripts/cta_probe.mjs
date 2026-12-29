// What the call-to-action control actually does in a real browser.
//
// The page has one control a person is meant to press, and it carried no pointer state
// at all: no hover, no press, no focus ring. Those are the states a static screenshot
// cannot show and a stylesheet cannot prove, so this drives Chrome over its own protocol
// and reports the computed values the page produced - fill, label colour, filter,
// transform, outline - in every state, in both themes, at two widths, and again with the
// reduced-motion preference forced.
//
//   PORT=9333 BASE=http://127.0.0.1:8123 THEME=dark WIDTH=1440 node scripts/cta_probe.mjs
//
// Emulation.setEmulatedMedia is the one thing the cloud browser cannot do, which is why
// the reduced-motion rule gets checked here.
const PORT = process.env.PORT || "9333";
const BASE = process.env.BASE || "http://127.0.0.1:8000";
const THEME = process.env.THEME || "light";
const WIDTH = Number(process.env.WIDTH || "1440");
const HEIGHT = Number(process.env.HEIGHT || "1000");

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

// Contrast as WCAG defines it, computed from whatever colour the browser reports, so the
// number belongs to the rendered page and not to a stylesheet someone typed.
const CONTRAST_HELPERS = `
function parseColour(css) {
  var m = /rgba?\\(([^)]+)\\)/.exec(css || "");
  if (!m) return null;
  var parts = m[1].split(/[ ,/]+/).filter(Boolean).map(Number);
  if (parts.length < 3) return null;
  return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
}
function luminance(c) {
  var s = [c.r, c.g, c.b].map(function (v) {
    v = v / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * s[0] + 0.7152 * s[1] + 0.0722 * s[2];
}
function over(fg, bg) {
  if (!fg || fg.a >= 0.999) return fg;
  return { r: fg.r * fg.a + bg.r * (1 - fg.a), g: fg.g * fg.a + bg.g * (1 - fg.a),
           b: fg.b * fg.a + bg.b * (1 - fg.a), a: 1 };
}
function ratio(a, b) {
  var la = luminance(a), lb = luminance(b);
  var hi = Math.max(la, lb), lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}
`;

const STYLES = `(function(){
  ${CONTRAST_HELPERS}
  var el = document.querySelector(".cta a");
  if (!el) return { error: "no .cta a on the page" };
  var cs = getComputedStyle(el);
  var bg = parseColour(cs.backgroundColor);
  var fg = parseColour(cs.color);
  var page = parseColour(getComputedStyle(document.body).backgroundColor) || {r:255,g:255,b:255,a:1};
  var fill = over(bg, page);
  var label = over(fg, fill);
  var outlineColour = parseColour(cs.outlineColor);
  return {
    fill: cs.backgroundColor, fillHex: "rgb(" + Math.round(fill.r) + ", " + Math.round(fill.g) + ", " + Math.round(fill.b) + ")",
    label: cs.color, labelContrast: Number(ratio(label, fill).toFixed(2)),
    filter: cs.filter, transform: cs.transform, transition: cs.transitionProperty + " " + cs.transitionDuration,
    boxShadow: cs.boxShadow, outlineWidth: cs.outlineWidth, outlineStyle: cs.outlineStyle,
    outlineColor: cs.outlineColor, outlineOffset: cs.outlineOffset,
    ringContrast: outlineColour ? Number(ratio(over(outlineColour, page), page).toFixed(2)) : null,
    page: getComputedStyle(document.body).backgroundColor,
    text: (el.textContent || "").trim(),
    theme: document.documentElement.getAttribute("data-theme") || "(none)",
    width: Math.round(el.getBoundingClientRect().width)
  };
})()`;

async function main() {
  const res = await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent("about:blank"), { method: "PUT" });
  if (!res.ok) throw new Error("new tab: HTTP " + res.status);
  const tab = await res.json();
  const cdp = await connect(tab.webSocketDebuggerUrl);
  await cdp.send("Page.enable", {});
  await cdp.send("Runtime.enable", {});
  await cdp.send("Emulation.setDeviceMetricsOverride",
                 { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });

  const ev = async (expression) => {
    const r = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.result && r.result.exceptionDetails) {
      throw new Error("page evaluation failed: " + ((r.result.exceptionDetails.exception || {}).description || ""));
    }
    return r.result && r.result.result ? r.result.result.value : null;
  };

  const load = async () => {
    await cdp.send("Page.navigate", { url: "about:blank" });
    await sleep(100);
    await cdp.send("Page.navigate", { url: BASE });
    for (let i = 0; i < 120; i++) {
      if (await ev("!!document.querySelector('.cta a')")) return true;
      await sleep(100);
    }
    return false;
  };

  // The page switches theme by data-theme from localStorage, not by prefers-color-scheme,
  // so the preference is set the way a person sets it and the page is reloaded. An
  // emulated colour-scheme would leave the light page in place and quietly measure light
  // twice.
  await cdp.send("Page.navigate", { url: BASE });
  await sleep(300);
  await ev("(function(){try{localStorage.setItem('theme', " + JSON.stringify(THEME) + ");}catch(e){return false;}return true;})()");
  if (!(await load())) throw new Error("the page never rendered a .cta a");

  // The control moves: the hero reorders below 900px, and tabbing scrolls the page. So its
  // centre is taken again before every pointer action rather than once at the start, which
  // is how the 390px hover first measured a point the button had already left.
  const boxNow = async () => {
    const b = await ev(`(function(){
      var el = document.querySelector(".cta a");
      el.scrollIntoView({block: "center"});
      var r = el.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    await sleep(200);
    return b;
  };
  const isHovered = () => ev("(function(){var el=document.querySelector('.cta a');return !!(el&&el.matches(':hover'));})()");
  const hover = async () => {
    // Move, then check the page agrees the control is hovered. A point that lands on a
    // sticky header or a sibling reads as "no hover", and would be reported as a missing
    // state the page actually has.
    for (let attempt = 0; attempt < 4; attempt++) {
      const b = await boxNow();
      await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: b.x, y: b.y + attempt * 2, buttons: 0 });
      await sleep(350);
      if (await isHovered()) return b;
    }
    return await boxNow();
  };
  let box = await boxNow();

  const out = { theme: THEME, width: WIDTH, states: {} };
  out.states.rest = await ev(STYLES);

  box = await hover();
  out.states.hover = await ev(STYLES);
  out.states.hover.hovered = await isHovered();

  box = await boxNow();
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y, buttons: 0 });
  await sleep(250);
  await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", buttons: 1, clickCount: 1 });
  await sleep(250);
  out.states.press = await ev(STYLES);
  // Release away from the control: press-and-release on a link is a click, and a click
  // navigates to the console - which is what happened first, leaving the rest of the
  // measurement running on the wrong page.
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: 2, y: 2, button: "left", buttons: 0, clickCount: 1 });
  await sleep(150);
  const stillHere = await ev("location.pathname.indexOf('index.html') !== -1 || location.pathname.endsWith('/')");
  if (!stillHere) throw new Error("the page navigated away during the press measurement: " + (await ev("location.href")));

  // Focus the way a keyboard user does it: from the top of the document, Tab until the
  // control has focus. focus() by script would prove nothing - the ring is what the tab
  // order produces.
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2, buttons: 0 });
  await ev("(function(){document.body.focus();window.scrollTo(0,0);return true;})()");
  let presses = 0;
  for (let i = 0; i < 30; i++) {
    await cdp.send("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 });
    presses += 1;
    await sleep(120);
    if (await ev("(function(){var a=document.activeElement;return !!(a&&a.matches&&a.matches('.cta a'));})()")) break;
  }
  out.tab_presses = presses;
  out.states.focus = await ev(STYLES);
  out.states.focus.element = await ev("(function(){var a=document.activeElement;return a?(a.tagName+':'+(a.textContent||'').trim().slice(0,20)):'none';})()");

  // Reduced motion: the lift has to go, the colour change has to stay.
  // Reduced motion, measured from a fresh load with the preference already in force: a
  // media feature forced mid-session leaves the page in whatever state the Tab walk put it
  // in, and the first attempt read "no filter" because the control was not hovered at all.
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2, buttons: 0 });
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  if (!(await load())) throw new Error("the page did not reload with reduced motion forced");
  out.reduced_motion_matches = await ev("window.matchMedia('(prefers-reduced-motion: reduce)').matches");
  await hover();
  out.states.hover_reduced = await ev(STYLES);
  out.states.hover_reduced.hovered = await isHovered();
  await cdp.send("Emulation.setEmulatedMedia", { features: [] });

  cdp.close();
  return JSON.stringify(out);
}

main()
  .then((json) => { process.stdout.write(json, () => process.exit(0)); })
  .catch((e) => { process.stderr.write("CTA PROBE FAILED: " + e.message + "\n"); process.exit(1); });
