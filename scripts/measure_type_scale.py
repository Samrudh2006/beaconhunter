#!/usr/bin/env python3
"""Every element's computed font size on a built page, at a width, as a list to compare.

Naming a size in a stylesheet is supposed to change nothing on screen. This is how that
is checked rather than asserted: dump the computed font size of every element that has
text of its own, before and after, and compare the two lists. Same length, same order,
same sizes means nothing moved; one differing row names the element that did.

    python3 scripts/measure_type_scale.py --page docs/index.html --width 1440 --json /tmp/before.json
    # ... edit the stylesheet ...
    python3 scripts/measure_type_scale.py --page docs/index.html --width 1440 --compare /tmp/before.json

Exit status: 0 when the measurement ran, and with --compare 1 when anything differs. This
is a measuring tool; scripts/check_type_scale.py is the guard that runs in CI.

What it does not measure: the size of text that is drawn inside an SVG, a canvas or an
image, because none of those has a computed font size. It measures elements, and a
pseudo-element's size is reported on the element that owns it.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import pathlib
import re
import subprocess
import sys

CHROME = "google-chrome"

JS = r"""
(function(){
var rows=[];
var all=document.querySelectorAll('body *');
for(var i=0;i<all.length;i++){
 var el=all[i];
 var tag=el.tagName.toLowerCase();
 if(['script','style','noscript','option'].indexOf(tag)>=0)continue;
 var own='';
 for(var j=0;j<el.childNodes.length;j++){var n=el.childNodes[j];if(n.nodeType===3)own+=n.nodeValue}
 own=own.trim();
 if(own.length<1)continue;
 var cs=getComputedStyle(el);
 if(cs.display==='none'||cs.visibility==='hidden')continue;
 var r=el.getBoundingClientRect();
 if(r.width<1||r.height<1)continue;
 var cls=(el.className||'').toString().trim().split(/\s+/).filter(Boolean).slice(0,2).join('.');
 rows.push({sel:tag+(cls?'.'+cls:''), size:cs.fontSize, weight:cs.fontWeight, style:cs.fontStyle,
            text:own.slice(0,40)});
}
var out={count:rows.length, rows:rows,
         distinct:[].concat.apply([], [Object.keys(rows.reduce(function(a,r){a[r.size]=1;return a},{}))])};
var pre=document.createElement('pre');pre.id='ts';pre.textContent='TS'+JSON.stringify(out)+'ENDTS';
document.body.appendChild(pre);
})();
"""


def measure(page: pathlib.Path, width: int, height: int = 900) -> dict:
    html = page.read_text()
    injected = html.replace("</body>", "<script>%s</script></body>" % JS)
    tmp = page.parent / "_type_scale.html"
    tmp.write_text(injected)
    try:
        proc = subprocess.run(
            [CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
             "--window-size=%d,%d" % (width, height), "--virtual-time-budget=6000",
             "--dump-dom", tmp.resolve().as_uri()],
            capture_output=True, text=True, timeout=120)
    finally:
        tmp.unlink(missing_ok=True)
    match = re.search(r'<pre id="ts">([^<]*)</pre>', proc.stdout, re.S)
    if not match:
        raise SystemExit("measurement block missing; chrome said: %s" % proc.stderr[-400:])
    body = html_lib.unescape(match.group(1)).strip()
    body = body[len("TS"):-len("ENDTS")]
    return json.loads(body)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--page", default="docs/index.html")
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--json", default="")
    parser.add_argument("--compare", default="")
    args = parser.parse_args(argv)
    result = measure(pathlib.Path(args.page), args.width)
    print("%d element(s) with text at %dpx, %d distinct size(s): %s"
          % (result["count"], args.width, len(result["distinct"]),
             ", ".join(sorted(result["distinct"], key=lambda s: float(s[:-2])))))
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(result, indent=1) + "\n")
        print("wrote %s" % args.json)
    if args.compare:
        before = json.loads(pathlib.Path(args.compare).read_text())
        if before["count"] != result["count"]:
            print("DIFFERS the page has %d elements with text, it had %d"
                  % (result["count"], before["count"]), file=sys.stderr)
            return 1
        moved = [(a["sel"], a["size"], b["size"]) for a, b in zip(before["rows"], result["rows"])
                 if a["size"] != b["size"] or a["weight"] != b["weight"]]
        if moved:
            for sel, was, now in moved[:12]:
                print("DIFFERS %s was %s now %s" % (sel, was, now), file=sys.stderr)
            print("%d element(s) changed size" % len(moved), file=sys.stderr)
            return 1
        print("identical: %d element(s) at the same size and weight as %s"
              % (result["count"], args.compare))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
