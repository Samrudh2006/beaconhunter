"""Tiny stdlib web server for the local demo.

Serves the static dashboard, the measured corpus results, and a drag-and-drop
endpoint that analyses an uploaded capture in-process.
"""

from __future__ import annotations

import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import analyze, asn

WEB_ROOT = os.path.join(os.path.dirname(__file__))
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css",
        ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}


def make_handler(results_dir: str, intel):
    popular, blocklist, asn_lookup = intel

    class Handler(BaseHTTPRequestHandler):
        server_version = "BeaconHunter/1.0"

        def log_message(self, fmt, *args):  # quieter output
            pass

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload) -> None:
            self._send(status, json.dumps(payload).encode(), "application/json")

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/index.json":
                return self._file_json(os.path.join(results_dir, "index.json"))
            if path == "/api/eval.json":
                return self._file_json(os.path.join(results_dir, "eval.json"))
            if path.startswith("/api/capture/"):
                cid = path.rsplit("/", 1)[-1].replace(".json", "")
                if not cid.replace("-", "").replace(".", "").isalnum():
                    return self._json(400, {"error": "bad id"})
                return self._file_json(os.path.join(results_dir, "captures", cid + ".json"))
            if path in ("/", "/index.html"):
                path = "/index.html"
            rel = path.lstrip("/")
            full = os.path.normpath(os.path.join(WEB_ROOT, rel))
            if not full.startswith(WEB_ROOT) or not os.path.isfile(full):
                return self._json(404, {"error": "not found"})
            ext = os.path.splitext(full)[1]
            with open(full, "rb") as fh:
                self._send(200, fh.read(), MIME.get(ext, "application/octet-stream"))

        def _file_json(self, path: str):
            if not os.path.isfile(path):
                return self._json(404, {"error": "no results yet"})
            with open(path, "rb") as fh:
                self._send(200, fh.read(), "application/json")

        def do_POST(self):  # noqa: N802
            if self.path.split("?")[0] != "/api/analyze":
                return self._json(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 400 * 1024 * 1024:
                return self._json(400, {"error": "empty or oversized upload"})
            name = os.path.basename(self.headers.get("X-Filename", "upload.pcap")) or "upload.pcap"
            fd, tmp = tempfile.mkstemp(suffix=os.path.splitext(name)[1] or ".pcap")
            try:
                with os.fdopen(fd, "wb") as fh:
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        fh.write(chunk)
                        remaining -= len(chunk)
                result = analyze.analyze_capture(
                    tmp, ja3_blocklist=blocklist, popular_domains=popular,
                    asn_lookup=asn_lookup, min_score=45.0)
                result["file"] = name
                self._json(200, result)
            except Exception as exc:  # noqa: BLE001 - surfaced to the browser
                self._json(500, {"error": str(exc)})
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    return Handler


def serve(results_dir: str, port: int = 8000, host: str = "127.0.0.1", intel=None) -> None:
    if intel is None:
        popular, blocklist, asn_lookup = {}, {}, None
    else:
        popular = analyze.load_popular_domains(getattr(intel, "popular", None))
        blocklist = analyze.load_ja3_blocklist(getattr(intel, "ja3", None))
        asn_lookup = asn.load(getattr(intel, "asn", None))
    httpd = ThreadingHTTPServer((host, port), make_handler(results_dir, (popular, blocklist, asn_lookup)))
    print("BeaconHunter demo on http://%s:%d" % (host, port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
