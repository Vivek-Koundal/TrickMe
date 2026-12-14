"""Inspect local socket metadata, UIAutomation screen-scrapers, and audio context."""

from __future__ import annotations

import os

import psutil

from core.models import Finding

BROWSER_NAMES = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "firefox.exe"}
RELAY_PORTS = {3000, 5000, 8000, 8080, 9222, 9223, 9333, 9515}

# Built-in Windows services and standard desktop shells that legitimately hold sockets/UIA
OS_AND_DEV_ALLOWLIST = {
    "system",
    "svchost.exe",
    "lsass.exe",
    "spoolsv.exe",
    "wininit.exe",
    "services.exe",
    "explorer.exe",
    "applicationframehost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "dwm.exe",
    "taskmgr.exe",
    "systemsettings.exe",
    "msedgewebview2.exe",
    "widgetboard.exe",
    "windowsterminal.exe",
    "openconsole.exe",
    "code.exe",
    "lively.exe",
    "whatsapp.root.exe",
}

SCRIPT_RUNTIMES = {"python.exe", "pythonw.exe", "node.exe", "pwsh.exe", "powershell.exe"}
PROCESS_APP_NAMES = {
    "code.exe": "Visual Studio Code",
    "code - insiders.exe": "Visual Studio Code Insiders",
    "whatsapp.exe": "WhatsApp",
    "whatsapp.root.exe": "WhatsApp",
    "discord.exe": "Discord",
    "slack.exe": "Slack",
    "teams.exe": "Microsoft Teams",
    "ms-teams.exe": "Microsoft Teams",
    "zoom.exe": "Zoom",
    "telegram.exe": "Telegram",
}
SCRIPT_RUNTIME_NAMES = {
    "node.exe": "Node.js",
    "python.exe": "Python",
    "pythonw.exe": "Python",
    "pwsh.exe": "PowerShell",
    "powershell.exe": "PowerShell",
}


def _display_app_name(process: psutil.Process, process_name: str) -> str:
    """Resolve common app executables and runtimes launched by known apps."""
    app_name = PROCESS_APP_NAMES.get(process_name)
    if app_name:
        return app_name

    parent = process
    for _ in range(4):
        try:
            parent = parent.parent()
            if parent is None:
                break
            parent_name = (parent.name() or "").lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            break
        app_name = PROCESS_APP_NAMES.get(parent_name)
        if app_name:
            runtime = SCRIPT_RUNTIME_NAMES.get(process_name, process_name)
            return f"{app_name} ({runtime})"

    return process_name or "Unknown app"


def audit_sockets() -> list[Finding]:
    """Report non-system listeners, script sockets, and browser loopback relay ports."""
    findings: list[Finding] = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        return [
            Finding(
                category="network",
                title="Socket inventory unavailable",
                detail="The checker could not review which apps are using network connections.",
                recommendation="Restart the helper and, if the issue continues, ask your device administrator to check its permissions.",
            )
        ]

    seen_sockets: set[tuple[int, str, str, str]] = set()
    for connection in connections:
        if connection.pid is None or connection.pid == os.getpid():
            continue
        try:
            process = psutil.Process(connection.pid)
            name = (process.name() or "").lower()
            exe = (process.exe() or "").lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        local_ip = getattr(connection.laddr, "ip", "")
        local_port = getattr(connection.laddr, "port", 0)
        remote_ip = getattr(connection.raddr, "ip", "")
        remote_port = getattr(connection.raddr, "port", 0)
        local_ep = f"{local_ip}:{local_port}"
        remote_ep = f"{remote_ip}:{remote_port}"

        dedup_key = (connection.pid, connection.status, local_ep, remote_ep)
        if dedup_key in seen_sockets:
            continue
        seen_sockets.add(dedup_key)

        # 1. Flag approved browsers connecting to local relay/debugging ports
        if name in BROWSER_NAMES and remote_ip in {"127.0.0.1", "::1"}:
            if remote_port in RELAY_PORTS or local_port in RELAY_PORTS:
                findings.append(
                    Finding(
                        category="network",
                        title="Browser connected to a local relay-style port",
                        detail=f"{name} has a loopback connection involving port "
                        f"{remote_port or local_port}.",
                        severity=4,
                        pid=connection.pid,
                        recommendation="Close the related local relay or automation app if it is not required for the exam.",
                        evidence={
                            "local": local_ep,
                            "remote": remote_ep,
                            "status": connection.status,
                        },
                    )
                )
            continue

        if name in BROWSER_NAMES or name in OS_AND_DEV_ALLOWLIST:
            continue
        if exe.startswith(r"c:\windows\system32"):
            continue
        if connection.status not in {psutil.CONN_LISTEN, psutil.CONN_ESTABLISHED}:
            continue

        is_script = name in SCRIPT_RUNTIMES
        severity = (
            5 if (is_script and connection.status == psutil.CONN_LISTEN)
            else 4 if is_script
            else 3 if connection.status == psutil.CONN_LISTEN
            else 1
        )
        findings.append(
            Finding(
                category="network",
                title="Non-browser process has an active network socket",
                detail=f"{name or 'Unknown process'} is {connection.status.lower()} "
                f"({local_ep} -> {remote_ep}).",
                severity=severity,
                pid=connection.pid,
                recommendation="Close this app if you do not recognize it or it is not needed during the exam.",
                evidence={
                    "process_name": name,
                    "app_name": _display_app_name(process, name),
                    "executable": exe,
                    "local": local_ep,
                    "remote": remote_ep,
                    "status": connection.status,
                },
            )
        )
    return findings


def audit_loaded_ui_automation() -> list[Finding]:
    """Flag UIAutomationCore.dll only in non-system or scripting processes."""
    findings: list[Finding] = []
    for process in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = (process.info.get("name") or "").lower()
            exe = (process.info.get("exe") or "").lower()
            if not name or name in OS_AND_DEV_ALLOWLIST or name in BROWSER_NAMES:
                continue
            if exe.startswith((r"c:\windows\system32", r"c:\windows\explorer.exe", r"c:\program files\windowsapps")):
                continue

            matches = sorted(
                {
                    mapping.path
                    for mapping in process.memory_maps(grouped=True)
                    if "uiautomationcore.dll" in mapping.path.lower()
                }
            )
            if matches:
                is_script_or_user = name in SCRIPT_RUNTIMES or "\\users\\" in exe
                findings.append(
                    Finding(
                        category="process",
                        title="Non-system process loaded UI Automation",
                        detail=f"{process.info.get('name')} loaded UIAutomationCore.dll "
                        " and may be able to read text and controls shown on screen.",
                        severity=5 if is_script_or_user else 1,
                        pid=process.pid,
                        evidence={
                            "process_name": process.info.get("name"),
                            "executable": process.info.get("exe"),
                            "module_paths": matches,
                        },
                        recommendation="Verify whether this process is permitted to read on-screen UI elements.",
                    )
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return findings


def audit_microphone_context() -> tuple[list[Finding], list[str]]:
    """Report microphone inventory limitations without claiming process attribution."""
    if os.name != "nt":
        return [], ["Microphone endpoint inventory is available only on Windows."]
    try:
        import comtypes  # noqa: F401
        from pycaw.pycaw import AudioUtilities  # noqa: F401
    except ImportError:
        return [], ["pycaw/comtypes unavailable; microphone session check was skipped."]
    return [], [
        "Installed pycaw exposes render-session inventory, not reliable per-process "
        "WASAPI capture attribution; no microphone-use finding was inferred."
    ]