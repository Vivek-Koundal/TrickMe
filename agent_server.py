"""Lightweight local background HTTP agent for the web-based exam proctor."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from main import run_scan  # noqa: E402
from collectors.process_identity import display_running_app_name  # noqa: E402

SCAN_INTERVAL_SECONDS = 3.0
ALLOWED_ORIGINS = frozenset(
    {
        "https://trickme-web.vercel.app",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    }
)
CHROME_EXTENSION_ORIGIN = re.compile(r"chrome-extension://[a-p]{32}\Z")
BROWSER_ACTIVITY_TTL_SECONDS = 90.0
MAX_BROWSER_REPORT_BYTES = 16_384
MAX_REPORTED_AI_SITES = 50
PORTAL_NETWORK_DETAILS = {
    "Browser connected to a local relay-style port": (
        "A browser is connected to a local relay or automation service."
    ),
    "Non-browser process has an active network socket": (
        "A non-browser app is using an active network connection."
    ),
    "Socket inventory unavailable": (
        "The checker could not review which apps are using network connections."
    ),
}
_AI_DOMAIN = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.IGNORECASE,
)
_LATEST_REPORT: dict[str, Any] = {"status": "scanning"}
_BROWSER_ACTIVITY: dict[str, Any] = {
    "sites": [],
    "observed_at": None,
    "received_monotonic": None,
}
_LOCK = threading.Lock()


def _safe_app_label(value: Any) -> str | None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 100
        or any(ord(char) < 32 for char in value)
        or "/" in value
        or "\\" in value
    ):
        return None
    return value.strip()


def _portal_running_apps(
    report: dict[str, Any], raw_findings: Any
) -> tuple[list[str], bool]:
    """Expose friendly app labels only, never process or network telemetry."""
    context = report.get("device_context")
    process_names = (
        context.get("background_processes")
        if isinstance(context, dict)
        else None
    )
    if not isinstance(process_names, list):
        process_names = []

    associated_app_names: dict[str, str] = {}
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue
            if finding.get("category") != "network":
                continue
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                continue
            process_name = _safe_app_label(evidence.get("process_name"))
            app_name = _safe_app_label(evidence.get("app_name"))
            if process_name and app_name:
                if app_name.endswith(" (Node.js)"):
                    app_name = app_name.removesuffix(" (Node.js)")
                associated_app_names[process_name.casefold()] = app_name

    app_names: set[str] = set()
    for process_name in process_names:
        safe_process_name = _safe_app_label(process_name)
        if not safe_process_name:
            continue
        app_name = associated_app_names.get(safe_process_name.casefold())
        display_name = app_name or display_running_app_name(safe_process_name)
        safe_display_name = _safe_app_label(display_name)
        if safe_display_name:
            app_names.add(safe_display_name)

    return (
        sorted(app_names, key=str.casefold),
        report.get("background_process_inventory_incomplete") is True,
    )


def _portal_ai_activity(activity: dict[str, Any]) -> dict[str, Any]:
    received_monotonic = activity.get("received_monotonic")
    monitor_active = (
        isinstance(received_monotonic, (int, float))
        and time.monotonic() - received_monotonic <= BROWSER_ACTIVITY_TTL_SECONDS
    )
    sites = activity.get("sites")
    providers = (
        sorted(
            {
                site["provider"].strip()
                for site in sites
                if isinstance(site, dict)
                and isinstance(site.get("provider"), str)
                and site["provider"].strip()
            }
        )
        if monitor_active and isinstance(sites, list)
        else []
    )
    return {"monitor_active": monitor_active, "providers": providers}


def _portal_report(
    report: dict[str, Any], activity: dict[str, Any]
) -> dict[str, Any]:
    """Return scan results and provider labels, excluding local telemetry."""
    ai_activity = _portal_ai_activity(activity)
    status = report.get("status")
    if status == "scanning":
        return {"status": "scanning", "ai_activity": ai_activity}
    if status == "error":
        return {
            "status": "error",
            "error": "The local scan failed. Check the helper's local output.",
            "ai_activity": ai_activity,
        }
    if status != "ok":
        return {
            "status": "error",
            "error": "The local scan result is unavailable.",
            "ai_activity": ai_activity,
        }

    findings: list[dict[str, Any]] = []
    seen_network_processes: set[str] = set()
    raw_findings = report.get("findings", [])
    running_apps, running_apps_incomplete = _portal_running_apps(report, raw_findings)
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue
            try:
                severity = int(finding.get("severity", 0))
            except (TypeError, ValueError):
                continue
            if severity < 4:
                continue
            safe_finding: dict[str, Any] = {"severity": severity}
            title = finding.get("title")
            safe_title = title
            detail = finding.get("detail")
            if finding.get("category") == "network":
                detail = PORTAL_NETWORK_DETAILS.get(
                    title if isinstance(title, str) else "",
                    "A network-related item needs review.",
                )
                if title == "Non-browser process has an active network socket":
                    evidence = finding.get("evidence")
                    process_name = (
                        evidence.get("process_name")
                        if isinstance(evidence, dict)
                        else None
                    )
                    app_name = (
                        evidence.get("app_name")
                        if isinstance(evidence, dict)
                        else None
                    )
                    if (
                        isinstance(app_name, str)
                        and app_name.strip()
                        and len(app_name) <= 100
                        and not any(ord(char) < 32 for char in app_name)
                        and "/" not in app_name
                        and "\\" not in app_name
                    ):
                        process_name = app_name.strip()
                    if (
                        isinstance(process_name, str)
                        and process_name.strip()
                        and len(process_name) <= 100
                        and not any(ord(char) < 32 for char in process_name)
                        and "/" not in process_name
                        and "\\" not in process_name
                    ):
                        process_name = process_name.strip()
                        process_key = process_name.casefold()
                        if process_key in seen_network_processes:
                            continue
                        seen_network_processes.add(process_key)
                        safe_title = f"Active network connection: {process_name}"
                        detail = "This app is using an active network connection."
            if isinstance(safe_title, str):
                safe_finding["title"] = safe_title
            if isinstance(detail, str):
                safe_finding["detail"] = detail
            recommendation = finding.get("recommendation")
            if isinstance(recommendation, str):
                safe_finding["recommendation"] = recommendation
            findings.append(safe_finding)

    score = report.get("integrity_score", 0)
    if not isinstance(score, (int, float)):
        score = 0
    result: dict[str, Any] = {
        "status": "ok",
        "integrity_score": score,
        "findings": findings,
        "running_apps": running_apps,
        "running_apps_incomplete": running_apps_incomplete,
        "ai_activity": ai_activity,
    }
    started_at = report.get("started_at")
    if isinstance(started_at, str):
        result["started_at"] = started_at
    return result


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
            activity = dict(_BROWSER_ACTIVITY)

        if self.headers.get("Origin"):
            payload = _portal_report(payload, activity)
        else:
            ai_activity = _portal_ai_activity(activity)
            payload["browser_activity"] = {
                "monitor_active": ai_activity["monitor_active"],
                "sites": activity["sites"] if ai_activity["monitor_active"] else [],
                "observed_at": activity["observed_at"]
                if ai_activity["monitor_active"]
                else None,
            }

        body = json.dumps(payload).encode("utf-8")
        self.send_response(503 if payload.get("status") == "error" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        global _BROWSER_ACTIVITY
        if self.path != "/browser-tabs":
            self.send_error(404)
            return

        origin = self.headers.get("Origin", "")
        if not CHROME_EXTENSION_ORIGIN.fullmatch(origin):
            self.send_error(403)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length <= 0 or length > MAX_BROWSER_REPORT_BYTES:
            self.send_error(413, "Invalid browser activity payload size")
            return

        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_error(400, "Invalid browser activity JSON")
            return
        if (
            not isinstance(payload, dict)
            or set(payload) != {"sites"}
            or not isinstance(payload.get("sites"), list)
        ):
            self.send_error(400, "Expected a sites list")
            return
        if len(payload["sites"]) > MAX_REPORTED_AI_SITES:
            self.send_error(400, "Too many reported AI sites")
            return

        sites: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in payload["sites"]:
            if not isinstance(item, dict) or set(item) != {"provider", "domain"}:
                self.send_error(400, "Invalid AI site entry")
                return
            provider = item.get("provider")
            domain = item.get("domain")
            if (
                not isinstance(provider, str)
                or not provider.strip()
                or len(provider) > 80
                or any(ord(char) < 32 for char in provider)
                or not isinstance(domain, str)
                or not _AI_DOMAIN.fullmatch(domain)
            ):
                self.send_error(400, "Invalid AI provider or domain")
                return
            normalized_domain = domain.lower()
            key = (provider.casefold(), normalized_domain)
            if key not in seen:
                seen.add(key)
                sites.append(
                    {"provider": provider.strip(), "domain": normalized_domain}
                )

        with _LOCK:
            _BROWSER_ACTIVITY = {
                "sites": sites,
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "received_monotonic": time.monotonic(),
            }

        self.send_response(204)
        self.end_headers()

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