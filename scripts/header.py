"""Draw the README header: the mark, the name, and a typed command line.

The typing is a clip-path animation; with animation disabled the clip stays
full width, so the header still reads as a static banner.
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "logos", "header.svg")

CMD = "$ python -m beaconhunter analyze 2026-11-16-netsupport.pcap"
RESULT = "3 findings  ·  1 labelled C2 flagged  ·  score 91.6 / 100"

W, H = 880, 250


def main():
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="BeaconHunter - C2 detection over real packet captures">
  <rect width="{W}" height="{H}" rx="12" fill="#0b0f14"/>
  <rect x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="12" fill="none" stroke="#1f2b38"/>

  <g transform="translate(36 34)">
    <rect width="56" height="56" rx="12" fill="#111821"/>
    <g transform="scale(2.3333)">
      <circle cx="12" cy="12" r="8.4" fill="none" stroke="#2dd4bf" stroke-width="2.4"/>
      <circle cx="12" cy="12" r="2.2" fill="#2dd4bf"/>
      <path d="M12 12 L17.2 6.8" stroke="#fbbf24" stroke-width="2.4" stroke-linecap="round"/>
      <circle cx="18.2" cy="5.8" r="3.1" fill="#fbbf24"/>
    </g>
  </g>

  <text x="110" y="62" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="30" font-weight="600" fill="#e2e9f2">BeaconHunter</text>
  <text x="110" y="86" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="13" fill="#93a4b8">C2 beacon, session, DNS-tunnel and JA3 detection over real packet captures</text>

  <rect x="36" y="120" width="{W - 72}" height="94" rx="8" fill="#111821" stroke="#1f2b38"/>
  <circle cx="54" cy="136" r="4" fill="#f87171" opacity="0.55"/>
  <circle cx="68" cy="136" r="4" fill="#fbbf24" opacity="0.55"/>
  <circle cx="82" cy="136" r="4" fill="#4ade80" opacity="0.55"/>

  <clipPath id="typed"><rect x="52" y="146" width="{W - 104}" height="24">
    <animate attributeName="width" values="0;{W - 104};{W - 104};0" keyTimes="0;0.55;0.92;1" dur="7s" repeatCount="indefinite"/>
  </rect></clipPath>
  <g clip-path="url(#typed)">
    <text x="52" y="164" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14" fill="#2dd4bf">{CMD}</text>
  </g>
  <rect x="52" y="148" width="9" height="17" fill="#2dd4bf">
    <animate attributeName="opacity" values="1;1;0;0" keyTimes="0;0.5;0.51;1" dur="1.1s" repeatCount="indefinite"/>
  </rect>

  <text x="52" y="196" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12.5" fill="#93a4b8">{RESULT}</text>
</svg>
'''
    with open(OUT, "w") as fh:
        fh.write(svg)
    print("logos/header.svg %d bytes" % len(svg))


if __name__ == "__main__":
    main()
