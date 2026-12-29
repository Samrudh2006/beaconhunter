#!/usr/bin/env python3
"""Measure a built page in a real browser at a given width.

The landing page is judged on things that only exist once a browser has laid it
out: the height of the gaps between blocks, how much of a panel's width its
content actually uses, and the contrast of every piece of text against the
background it is painted on. Reading the HTML does not tell you any of that, so
this script loads the page in headless Chrome, runs the measurement in the page,
and prints the numbers.

    python3 scripts/measure_page.py --page docs/index.html --width 1440
    python3 scripts/measure_page.py --page docs/index.html --width 1440 --summary

Exit status is 0 whenever the measurement ran; this is a measuring tool, not a
guard. The numbers it prints are what the guards and the report use.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

CHROME = "google-chrome"

JS = r"""
(function(){
function lum(c){var s=c.map(function(v){v/=255;return v<=0.03928?v/12.92:Math.pow((v+0.055)/1.055,2.4)});return 0.2126*s[0]+0.7152*s[1]+0.0722*s[2]}
function ratio(a,b){var l1=lum(a),l2=lum(b);return ((Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05))}
function parse(c){var m=c.match(/rgba?\(([^)]+)\)/);if(!m)return null;var p=m[1].split(',').map(function(x){return parseFloat(x)});return {r:p[0],g:p[1],b:p[2],a:p.length>3?p[3]:1}}
function over(fg,bg){var a=fg.a;return [fg.r*a+bg[0]*(1-a),fg.g*a+bg[1]*(1-a),fg.b*a+bg[2]*(1-a)]}
function effBg(el){var chain=[];var n=el;while(n&&n.nodeType===1){var c=parse(getComputedStyle(n).backgroundColor);if(c&&c.a>0)chain.push(c);if(c&&c.a>=1)break;n=n.parentElement}
 var base=[255,255,255];for(var i=chain.length-1;i>=0;i--){base=over(chain[i],base)}return base}
function name(el){var c=(el.className||'').toString().split(' ').filter(Boolean).slice(0,2).join('.');return el.tagName.toLowerCase()+(c?'.'+c:'')}
var out={contrast:[],gaps:[],cards:[],imgs:[],height:document.documentElement.scrollHeight,width:window.innerWidth,examined:{text:0,panels:0,containers:0},samples:[],cover:[],typeScale:{}};
var all=document.querySelectorAll('body *');
for(var i=0;i<all.length;i++){var el=all[i];
 var tag=el.tagName.toLowerCase(); if(['script','style','svg','path','noscript','option'].indexOf(tag)>=0)continue;
 var own=''; for(var j=0;j<el.childNodes.length;j++){var n=el.childNodes[j];if(n.nodeType===3)own+=n.nodeValue}
 own=own.trim(); if(own.length<2)continue; out.examined.text++;
 var cs=getComputedStyle(el); if(cs.display==='none'||cs.visibility==='hidden'||parseFloat(cs.opacity)===0)continue;
 var r=el.getBoundingClientRect(); if(r.width<2||r.height<2)continue;
 var fg=parse(cs.color); if(!fg)continue;
 var bg=effBg(el); var fgc=over(fg,bg);
 var size=parseFloat(cs.fontSize); var weight=parseInt(cs.fontWeight)||400;
 var tk=size+'/'+weight; out.typeScale[tk]=(out.typeScale[tk]||0)+1;
 var large = size>=24 || (size>=18.66 && weight>=700);
 var cr=ratio(fgc,bg); var need=large?3:4.5;
 if(out.samples.length<6)out.samples.push({sel:name(el),ratio:Math.round(cr*100)/100,size:size,weight:weight,fg:cs.color,bg:'rgb('+bg.map(Math.round).join(',')+')'});
 if(cr<need){out.contrast.push({sel:name(el),text:own.slice(0,60),fg:cs.color,bg:'rgb('+bg.map(Math.round).join(',')+')',ratio:Math.round(cr*100)/100,need:need,size:size,weight:weight})}
}
function gapsIn(container,label){var kids=[];for(var i=0;i<container.children.length;i++){var c=container.children[i];var cs=getComputedStyle(c);if(cs.display==='none')continue;var r=c.getBoundingClientRect();if(r.height<1)continue;kids.push({el:c,r:r})}
 for(var k=1;k<kids.length;k++){var g=kids[k].r.top-kids[k-1].r.bottom; if(g>120){out.gaps.push({where:label,after:name(kids[k-1].el),before:name(kids[k].el),gap:Math.round(g)})}}}
var main=document.querySelector('main')||document.body; gapsIn(main,'main');
var secs=document.querySelectorAll('section, .mech li, footer'); for(var i=0;i<secs.length;i++)gapsIn(secs[i],name(secs[i]));
var coverEls=document.querySelectorAll('main > section, main > .hero, footer');
for(var i=0;i<coverEls.length;i++){var se=coverEls[i];var sr=se.getBoundingClientRect();if(sr.height<20)continue;
 var maxB=-1e9,minT=1e9,maxR=-1e9,minL=1e9;var kids=se.querySelectorAll('*');
 for(var k=0;k<kids.length;k++){var ch=kids[k];var rr=ch.getBoundingClientRect();if(rr.width<4||rr.height<4)continue;if(rr.bottom>maxB)maxB=rr.bottom;if(rr.top<minT)minT=rr.top;if(rr.right>maxR)maxR=rr.right;if(rr.left<minL)minL=rr.left}
 if(maxB<-1e8)continue; var cH=maxB-minT, cW=maxR-minL;
 out.cover.push({sel:name(se),h:Math.round(sr.height),contentH:Math.round(cH),coverH:Math.round(100*cH/sr.height),coverW:Math.round(100*cW/sr.width)})}
var panels=document.querySelectorAll('.panel,.card,.stat,.tile,.box');
for(var i=0;i<panels.length;i++){var p=panels[i];var cs=getComputedStyle(p);var pr=p.getBoundingClientRect();if(pr.width<60)continue; out.examined.panels++;
 var padR=parseFloat(cs.paddingRight)||0,padL=parseFloat(cs.paddingLeft)||0;
 var maxRight=-1e9;
 for(var k=0;k<p.children.length;k++){var c=p.children[k];var r=c.getBoundingClientRect();if(r.width<1)continue;if(r.right>maxRight)maxRight=r.right}
 if(maxRight<-1e8)continue; var innerW=pr.width-padR-padL; var used=maxRight-(pr.left+padL); var unused=innerW>0?1-used/innerW:0;
 if(unused>=0.33)out.cards.push({sel:name(p),w:Math.round(pr.width),unusedPct:Math.round(unused*100)})}
var imgs=document.querySelectorAll('img');
for(var i=0;i<imgs.length;i++){var im=imgs[i];out.imgs.push({src:(im.getAttribute('src')||'').slice(0,60),alt:im.hasAttribute('alt')?im.getAttribute('alt'):null,loaded:im.complete&&im.naturalWidth>0,w:Math.round(im.getBoundingClientRect().width)})}
var txt=document.body.innerText;
out.sections={h1:(document.querySelector('h1')||{}).innerText||'',demo_link:!!document.querySelector('a[href*="demo"]'),
 limits:/limit|does not|cannot|not detect/i.test(txt),footer:!!document.querySelector('footer'),
 proof_numbers:txt.match(/\d+ of \d+/g)||[],sources:/source:|results\//i.test(txt)}
out.hidden=[];var secs2=document.querySelectorAll('section,footer,.panel,.mech li');
for(var i=0;i<secs2.length;i++){var e=secs2[i];var cs2=getComputedStyle(e);var o=parseFloat(cs2.opacity);
 var r2=e.getBoundingClientRect();
 if(o<1||cs2.visibility==='hidden'||cs2.display==='none')out.hidden.push({sel:name(e),opacity:o,vis:cs2.visibility,top:Math.round(r2.top+window.scrollY),h:Math.round(r2.height)})}
out.textHidden=0;var allT=document.querySelectorAll('body *');
for(var i=0;i<allT.length;i++){var e2=allT[i];var t2='';for(var j2=0;j2<e2.childNodes.length;j2++){if(e2.childNodes[j2].nodeType===3)t2+=e2.childNodes[j2].nodeValue}
 if(t2.trim().length<2)continue;var c2=getComputedStyle(e2);if(parseFloat(c2.opacity)<1&&parseFloat(c2.opacity)>0)out.textHidden++}

// Column balance. Two things are measured, both from dangle's definition:
//   trailing emptiness - space below the last painted thing inside a column's own
//     box, counted only when that box paints something (a background different from
//     its parent's, or a border), because a transparent stretched item is a row of
//     equal-height cells doing its job;
//   column imbalance - the region where only the taller column of a grid has
//     content. A child wider than two thirds of the grid spans columns and is not a
//     column, so it is skipped.
function paints(el){var cs=getComputedStyle(el);var bg=cs.backgroundColor;var par=el.parentElement?getComputedStyle(el.parentElement).backgroundColor:'';
 var border=(parseFloat(cs.borderTopWidth)||0)+(parseFloat(cs.borderBottomWidth)||0)+(parseFloat(cs.borderLeftWidth)||0)+(parseFloat(cs.borderRightWidth)||0);
 return (bg && bg!=='rgba(0, 0, 0, 0)' && bg!==par) || border>0}
function lastPainted(el, limitBottom){var best=el.getBoundingClientRect().top;var kids=el.querySelectorAll('*');
 for(var i=0;i<kids.length;i++){var k=kids[i];var cs=getComputedStyle(k);if(cs.display==='none'||cs.visibility==='hidden')continue;
  var own='';for(var j=0;j<k.childNodes.length;j++){if(k.childNodes[j].nodeType===3)own+=k.childNodes[j].nodeValue}
  if(!own.trim()&&!paints(k)&&!k.querySelector('img,svg,canvas,hr'))continue;
  var r=k.getBoundingClientRect();if(r.height<2)continue;if(r.bottom>best)best=r.bottom}
 return Math.min(best, limitBottom)}
out.columns=[];out.gridsSeen=0;
var grids=document.querySelectorAll('main section, main, footer, .mech, .stats, .chain, .hero');
for(var g=0;g<grids.length;g++){var gr=grids[g];var gcs=getComputedStyle(gr);
 if(gcs.display.indexOf('grid')<0&&gcs.display!=='flex')continue;
 var grr=gr.getBoundingClientRect();if(grr.width<200)continue;
 var kids=[],spanning=0;
 // A grid with two or more tracks has columns whatever their widths, so nothing
 // is skipped there. Only in a flex row is a child wider than two thirds of the
 // row treated as spanning rather than sitting beside the others.
 var tracks=(gcs.gridTemplateColumns||'').split(' ').filter(function(t){return t&&t!=='none'}).length;
 for(var i=0;i<gr.children.length;i++){var k=gr.children[i];var r=k.getBoundingClientRect();if(r.width<8||r.height<8)continue;
  if(tracks<2&&r.width>grr.width*0.66){spanning++;continue}
  kids.push({el:k,r:r,paint:paints(k),text:(k.innerText||'').trim().length,visual:!!k.querySelector('img,svg,table,pre')})}
 if(kids.length<2)continue;
 out.gridsSeen++;
 var trail=[],bottoms=[];
 for(var i=0;i<kids.length;i++){var k=kids[i];var lp=lastPainted(k.el, k.r.bottom);var empty=Math.round(k.r.bottom-lp);
  bottoms.push(Math.round(lp));
  if(k.paint&&empty>60)trail.push({sel:name(k.el),empty:empty})}
 // A label rail - one short word beside the content it labels - is the layout doing
 // its job, so it is not a column for this measure.
 // Columns are compared within a row, never across rows: a multi-row grid measured
 // column against column reports the distance between the rows, which no reader sees.
 var rowsByTop={};
 for(var i=0;i<kids.length;i++){if(kids[i].text<=16&&!kids[i].visual)continue;
  var key=Math.round(kids[i].r.top/4)*4;rowsByTop[key]=rowsByTop[key]||[];rowsByTop[key].push(bottoms[i])}
 var imb=0,rowNo=0;
 var keys=Object.keys(rowsByTop).sort(function(a,b){return a-b});
 for(var ri=0;ri<keys.length;ri++){var grp=rowsByTop[keys[ri]];if(grp.length<2)continue;
  var d=Math.round(Math.max.apply(null,grp)-Math.min.apply(null,grp));
  if(d>imb){imb=d;rowNo=ri+1}}
 if(trail.length||imb>60)out.columns.push({grid:name(gr),cells:kids.length,trailing:trail,imbalance:imb,row:rowNo})}

var pre=document.createElement('pre');pre.id='m';pre.textContent='MEASURE'+JSON.stringify(out)+'ENDMEASURE';document.body.appendChild(pre);
})();
"""


def measure(page: pathlib.Path, width: int, height: int = 900, theme: str | None = None) -> dict:
    html = page.read_text()
    forced = ""
    if theme:
        forced = ("<script>document.documentElement.setAttribute('data-theme','%s')</script>" % theme)
    injected = html.replace("</body>", forced + "<script>%s</script></body>" % JS)
    tmp = page.parent / "_measure.html"
    tmp.write_text(injected)
    try:
        proc = subprocess.run(
            [
                CHROME,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--hide-scrollbars",
                "--window-size=%d,%d" % (width, height),
                "--virtual-time-budget=6000",
                "--dump-dom",
                page.parent.joinpath("_measure.html").resolve().as_uri(),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        tmp.unlink(missing_ok=True)
    # The measurement sits in the <pre id="m"> the injected script appends. Match the
    # element, not the bare marker: the script's own source text also contains it.
    match = re.search(r'<pre id="m">([^<]*)</pre>', proc.stdout, re.S)
    if not match:
        raise SystemExit("measurement block missing from the rendered page; chrome said: %s" % proc.stderr[-400:])
    body = html_lib.unescape(match.group(1)).strip()
    if body.startswith("MEASURE"):
        body = body[len("MEASURE"):]
    if body.endswith("ENDMEASURE"):
        body = body[: -len("ENDMEASURE")]
    return json.loads(body)


def summary(result: dict) -> str:
    lines = [
        "page %d px wide, %d px tall" % (result["width"], result["height"]),
        "contrast defects: %d" % len(result["contrast"]),
    ]
    for c in result["contrast"]:
        lines.append("  %-28s %5.2f:1 (needs %.1f) %s :: %s" % (c["sel"], c["ratio"], c["need"], c["fg"], c["text"][:40]))
    lines.append("gaps over 120 px: %d" % len(result["gaps"]))
    for g in result["gaps"]:
        lines.append("  %-22s %s -> %s : %d px" % (g["where"], g["after"], g["before"], g["gap"]))
    lines.append("panels with a third or more of their width unused: %d" % len(result["cards"]))
    for c in result["cards"]:
        lines.append("  %-30s width %d, unused %d%%" % (c["sel"], c["w"], c["unusedPct"]))
    lines.append("images: %d" % len(result["imgs"]))
    for i in result["imgs"]:
        lines.append("  %s alt=%r loaded=%s w=%d" % (i["src"], i["alt"], i["loaded"], i["w"]))
    ex = result.get("examined", {})
    ts = result.get("typeScale", {})
    lines.append("type scale: %d distinct size/weight pairs for %d text elements: %s" % (len(ts), ex.get("text", 0), ", ".join("%s x%d" % (k, v) for k, v in sorted(ts.items(), key=lambda kv: -kv[1]))))
    lines.append("examined: %d text elements, %d panels, %d images" % (ex.get("text", 0), ex.get("panels", 0), len(result["imgs"])))
    for smp in result.get("samples", []):
        lines.append("  sample %-24s %5.2f:1 %s on %s (%spx/%s)" % (smp["sel"], smp["ratio"], smp["fg"], smp["bg"], smp["size"], smp["weight"]))
    lines.append("section fill:")
    for cv in result.get("cover", []):
        lines.append("  %-26s box %4d px, content %4d px (%d%% of height, %d%% of width)" % (cv["sel"], cv["h"], cv["contentH"], cv["coverH"], cv["coverW"]))
    cols = result.get("columns", [])
    lines.append("column balance: %d grid(s) examined, %d with a problem" % (result.get("gridsSeen", 0), len(cols)))
    for c in cols:
        lines.append("  %-28s %d cells, imbalance %d px, trailing %s"
                     % (c["grid"], c["cells"], c["imbalance"], c.get("row", "-"), c["trailing"] or "none"))
    lines.append("elements not fully opaque: %d (text elements partially transparent: %d)" % (len(result.get("hidden", [])), result.get("textHidden", 0)))
    for h in result.get("hidden", []):
        lines.append("  %-30s opacity %.2f vis %s top %d h %d" % (h["sel"], h["opacity"], h["vis"], h["top"], h["h"]))
    s = result["sections"]
    lines.append("sections: h1=%r demo_link=%s limits=%s footer=%s sources=%s" % (s["h1"][:60], s["demo_link"], s["limits"], s["footer"], s["sources"]))
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--page", default="docs/index.html")
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--theme", default=None, help="force data-theme light or dark before measuring")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    result = measure(pathlib.Path(args.page), args.width, args.height, args.theme)
    if args.json:
        print(json.dumps(result, indent=1))
    elif args.summary:
        print(summary(result))
    else:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
