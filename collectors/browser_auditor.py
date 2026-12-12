"""Audit Chromium browser launch options, extension manifests, and native hosts."""

from __future__ import annotations

import json
import os
from pathlib import Path

import psutil

from core.models import Finding

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

BROWSER_NAMES = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe"}
RISKY_PERMISSIONS = {
    "desktopCapture",
    "tabCapture",
    "debugger",
    "userScripts",
    "clipboardRead",
    "<all_urls>",
}
HOST_REGISTRY_PATHS = (
    r"Software\Google\Chrome\NativeMessagingHosts",
    r"Software\Microsoft\Edge\NativeMessagingHosts",
)


def _default_user_data_dirs() -> set[Path]:
    """Return resolved default Chromium User Data directories."""
    defaults: set[Path] = set()
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        return defaults
    for folder in (
        r"Google\Chrome\User Data",
        r"Microsoft\Edge\User Data",
        r"BraveSoftware\Brave-Browser\User Data",
        r"Vivaldi\User Data",
    ):
        candidate = Path(base) / folder
        if candidate.exists():
            defaults.add(candidate.resolve())
    return defaults


def _browser_processes() -> list[psutil.Process]:
    result: list[psutil.Process] = []
    for process in psutil.process_iter(["name"]):
        try:
            if (process.info.get("name") or "").lower() in BROWSER_NAMES:
                result.append(process)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return result


def _extract_user_data_dir(command: list[str]) -> str | None:
    for index, value in enumerate(command):
        if value.startswith("--user-data-dir="):
            return value.split("=", 1)[1].strip('"')
        if value == "--user-data-dir" and index + 1 < len(command):
            return command[index + 1].strip('"')
    return None


def _profile_roots(processes: list[psutil.Process]) -> dict[str, set[str]]:
    roots: dict[str, set[str]] = {}
    for process in processes:
        try:
            matched = _extract_user_data_dir(process.cmdline())
            if matched:
                roots.setdefault(matched, set()).add(str(process.pid))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    for default_dir in _default_user_data_dirs():
        roots.setdefault(str(default_dir), set())
    return roots


def _manifest_permissions(manifest: dict[str, object]) -> set[str]:
    raw: set[str] = set()
    for key in ("permissions", "optional_permissions", "host_permissions"):
        value = manifest.get(key, [])
        if isinstance(value, list):
            raw.update(item for item in value if isinstance(item, str))
    for content_script in manifest.get("content_scripts", []):
        if isinstance(content_script, dict):
            matches = content_script.get("matches", [])
            if isinstance(matches, list):
                raw.update(item for item in matches if isinstance(item, str))
    if any(item in {"<all_urls>", "http://*/*", "https://*/*"} for item in raw):
        raw.add("<all_urls>")
    return raw


def _resolve_extension_name(manifest: dict[str, object], version_dir: Path) -> str:
    """Resolve __MSG_...__ placeholders from _locales/en/messages.json when present."""
    raw_name = str(manifest.get("name") or version_dir.parent.name)
    if raw_name.startswith("__MSG_") and raw_name.endswith("__"):
        msg_key = raw_name[6:-2]
        for locale in ("en", "en_US", "en_GB"):
            msg_file = version_dir / "_locales" / locale / "messages.json"
            if msg_file.is_file():
                try:
                    messages = json.loads(msg_file.read_text(encoding="utf-8"))
                    for k, v in messages.items():
                        if k.lower() == msg_key.lower() and isinstance(v, dict) and "message" in v:
                            return str(v["message"])
                except Exception:
                    pass
    return raw_name


def _scan_extension_root(root: Path, profile: str, pids: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    if not root.is_dir():
        return findings
    try:
        manifests = list(root.glob("*/**/manifest.json"))[:500]
    except OSError:
        return findings

    for manifest_path in manifests:
        try:
            if manifest_path.stat().st_size > 2_000_000:
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                continue
            permissions = _manifest_permissions(manifest)
            matched = sorted(permissions & RISKY_PERMISSIONS)
            if not matched:
                continue
            name = _resolve_extension_name(manifest, manifest_path.parent)
            profile_label = Path(profile).name
            is_high = any(p in matched for p in ("debugger", "desktopCapture", "tabCapture"))
            findings.append(
                Finding(
                    category="browser",
                    title=f"Browser extension with screen/page access: {name}",
                    detail=f"Browser add-on '{name}' can access screen, page, or other sensitive browser information.",
                    severity=6 if is_high else 4,
                    pid=int(next(iter(pids))) if pids and next(iter(pids)).isdigit() else None,
                    profile=profile,
                    evidence={
                        "extension_name": name,
                        "profile": profile_label,
                        "permissions": matched,
                    },
                    recommendation=f"Turn off or remove '{name}' from your browser's extensions before starting the exam.",
                )
            )
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
    return findings


def _audit_native_hosts() -> list[Finding]:
    findings: list[Finding] = []
    if os.name != "nt" or winreg is None:
        return findings
    for registry_path in HOST_REGISTRY_PATHS:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_path) as root:
                index = 0
                while True:
                    try:
                        host = winreg.EnumKey(root, index)
                    except OSError:
                        break
                    index += 1
                    findings.append(
                        Finding(
                            category="browser",
                            title=f"Browser-to-desktop bridge registered ({host})",
                            detail=f"Browser add-on '{host}' can communicate with an app installed on this device.",
                            severity=2,
                            evidence={"host_name": host, "registry_path": registry_path},
                            recommendation="If you do not recognize this browser-to-app connection, ask your device administrator to review it.",
                        )
                    )
        except OSError:
            continue
    return findings


def audit_browsers() -> list[Finding]:
    findings: list[Finding] = []
    processes = _browser_processes()
    roots = _profile_roots(processes)
    default_dirs = _default_user_data_dirs()
    flagged_custom_dirs: set[Path] = set()

    for process in processes:
        try:
            command = process.cmdline()
            joined = " ".join(command)
            if "--remote-debugging-port" in joined:
                findings.append(
                    Finding(
                        category="browser",
                        title="Browser remote-control debugging port is open",
                        detail="The browser was started in a mode that can let another app read or control its tabs.",
                        severity=9,
                        pid=process.pid,
                        evidence={"arguments": [arg for arg in command if "debug" in arg.lower()]},
                        recommendation="Close all browser windows and relaunch Chrome normally without debugging flags.",
                    )
                )

            custom_dir_str = _extract_user_data_dir(command)
            if custom_dir_str:
                resolved_dir = Path(custom_dir_str).resolve()
                if resolved_dir not in default_dirs and resolved_dir not in flagged_custom_dirs:
                    flagged_custom_dirs.add(resolved_dir)
                    findings.append(
                        Finding(
                            category="browser",
                            title="Browser running with an isolated custom profile",
                            detail="The browser is using a separate profile instead of its usual profile, which can happen when another app starts it.",
                            severity=5,
                            pid=process.pid,
                            evidence={"user_data_dir": str(resolved_dir)},
                            recommendation="Close automated browser instances and use a standard browser profile.",
                        )
                    )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    scanned_dirs: set[Path] = set()
    for root_text, pids in roots.items():
        base = Path(root_text)
        try:
            profiles = [
                child
                for child in base.iterdir()
                if child.is_dir() and (child / "Extensions").is_dir()
            ][:50]
        except OSError:
            profiles = []

        for profile_path in profiles:
            ext_dir = (profile_path / "Extensions").resolve()
            if ext_dir in scanned_dirs:
                continue
            scanned_dirs.add(ext_dir)
            findings.extend(_scan_extension_root(ext_dir, str(profile_path), pids))

    findings.extend(_audit_native_hosts())
    return findings