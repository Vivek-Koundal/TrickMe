"""Lightweight local background HTTP agent for the web-based exam proctor."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from main import run_scan  # noqa: E402

SCAN_INTERVAL_SECONDS = 3.0
ALLOWED_ORIGINS = frozenset({"https://trickme-web.vercel.app"})
_LATEST_REPORT: dict[str, Any] = {"status": "scanning"}
_LOCK = threading.Lock()


def _background_scanner_loop(interval_seconds: float = SCAN_INTERVAL_SECONDS) -> None:
    """Continuously refresh the cached read-only scan report."""
    global _LATEST_REPORT
    while True:
        started = time.monotonic()
        try:
            report = run_scan()
            report["status"] = "ok"
            with _LOCK:
                _LATEST_REPORT = report
        except Exception as exc:
            with _LOCK:
                _LATEST_REPORT = {
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
        time.sleep(max(0.0, interval_seconds - (time.monotonic() - started)))


class LocalIntegrityHandler(BaseHTTPRequestHandler):
    """Serve live device integrity status to the hosted exam web app."""

    def _send_cors_headers(self) -> None:
        self.send_header("Vary", "Origin")
        origin = self.headers.get("Origin")
        if origin not in ALLOWED_ORIGINS:
            return

        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        if self.path not in ("/status", "/health"):
            self.send_response(404)
            self._send_cors_headers()
            self.end_headers()
            return

        with _LOCK:
            payload = dict(_LATEST_REPORT)

        body = json.dumps(payload).encode("utf-8")
        self.send_response(503 if payload.get("status") == "error" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep background agent silent


def start_agent(port: int = 8765) -> None:
    worker = threading.Thread(target=_background_scanner_loop, daemon=True)
    worker.start()
    server = ThreadingHTTPServer(("127.0.0.1", port), LocalIntegrityHandler)
    server.daemon_threads = True
    print(f"IntegrityGuard local agent running on http://127.0.0.1:{port}/status")
    server.serve_forever()


if __name__ == "__main__":
    start_agent()