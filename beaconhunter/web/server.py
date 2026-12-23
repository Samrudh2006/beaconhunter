"""Tiny stdlib web server for the local demo.

Serves the static dashboard, the measured corpus results, and a drag-and-drop
endpoint that analyses an uploaded capture in-process.
"""

from __future__ import annotations

import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import analyze, asn, triage

WEB_ROOT = os.path.join(os.path.dirname(__file__))
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css",
        ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}


def make_handler(results_dir: str, intel, cases_path: str = "cases.json"):
    popular, blocklist, asn_lookup = intel
    # One store for the whole server, so two tabs share the analyst's decisions
    # instead of each keeping its own copy in local storage.
    store = triage.Store(cases_path)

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
            if path == "/api/cases":
                return self._json(200, {
                    "stats": store.stats(),
                    "cases": [case.to_dict() for case in store.cases.values()],
                    "suppressions": store.suppressions,
                    "store": os.path.abspath(cases_path),
                })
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
            route = self.path.split("?")[0]
            if route == "/api/cases/mark":
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    return self._json(400, {"error": "bad body"})
                try:
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return self._json(400, {"error": "body is not JSON"})
                case_id = str(payload.get("id", ""))
                if case_id not in store.cases:
                    return self._json(404, {"error": "no such case"})
                try:
                    case = store.set_state(case_id, str(payload.get("state", "")),
                                           by=str(payload.get("by", "")),
                                           reason=str(payload.get("reason", "")),
                                           scope=str(payload.get("scope", "endpoint")))
                except (ValueError, KeyError) as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(200, {"case": case.to_dict(), "stats": store.stats()})
            if route == "/api/cases/open":
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    return self._json(400, {"error": "bad body"})
                try:
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return self._json(400, {"error": "body is not JSON"})
                case = store.open_case(payload, by=str(payload.get("by", "")),
                                       reason=str(payload.get("reason", "")))
                return self._json(200, {"case": case.to_dict(), "stats": store.stats()})
            if route != "/api/analyze":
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


def serve(results_dir: str, port: int = 8000, host: str = "127.0.0.1", intel=None,
          cases_path: str = "cases.json") -> None:
    if intel is None:
        popular, blocklist, asn_lookup = {}, {}, None
    else:
        popular = analyze.load_popular_domains(getattr(intel, "popular", None))
        blocklist = analyze.load_ja3_blocklist(getattr(intel, "ja3", None))
        asn_lookup = asn.load(getattr(intel, "asn", None))
    httpd = ThreadingHTTPServer((host, port),
                                make_handler(results_dir, (popular, blocklist, asn_lookup),
                                             cases_path=cases_path))
    print("BeaconHunter demo on http://%s:%d" % (host, port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
