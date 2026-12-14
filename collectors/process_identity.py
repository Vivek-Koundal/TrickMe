"""Translate common executable names into readable application labels."""

from __future__ import annotations

import psutil

PROCESS_APP_NAMES = {
    "brave.exe": "Brave",
    "chrome.exe": "Google Chrome",
    "code.exe": "Visual Studio Code",
    "code - insiders.exe": "Visual Studio Code Insiders",
    "discord.exe": "Discord",
    "firefox.exe": "Firefox",
    "ms-teams.exe": "Microsoft Teams",
    "msedge.exe": "Microsoft Edge",
    "msteams.exe": "Microsoft Teams",
    "slack.exe": "Slack",
    "teams.exe": "Microsoft Teams",
    "telegram.exe": "Telegram",
    "whatsapp.exe": "WhatsApp",
    "whatsapp.root.exe": "WhatsApp",
    "zoom.exe": "Zoom",
}

SCRIPT_RUNTIME_NAMES = {
    "node.exe": "Node.js",
    "powershell.exe": "PowerShell",
    "pwsh.exe": "PowerShell",
    "python.exe": "Python",
    "pythonw.exe": "Python",
}


def display_process_name(
    process_name: str,
    process: psutil.Process | None = None,
) -> str:
    """Return a known app label, attributing common runtimes to known parents."""
    normalized_name = process_name.strip().casefold()
    app_name = PROCESS_APP_NAMES.get(normalized_name)
    if app_name:
        return app_name

    runtime = SCRIPT_RUNTIME_NAMES.get(normalized_name)
    if process is not None and runtime:
        parent = process
        for _ in range(4):
            try:
                parent = parent.parent()
                if parent is None:
                    break
                parent_name = (parent.name() or "").casefold()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                break
            app_name = PROCESS_APP_NAMES.get(parent_name)
            if app_name:
                return f"{app_name} ({runtime})"

    return process_name.strip() or "Unknown app"


def display_running_app_name(process_name: str) -> str:
    """Return a display label without looking up process details."""
    normalized_name = process_name.strip().casefold()
    return (
        PROCESS_APP_NAMES.get(normalized_name)
        or SCRIPT_RUNTIME_NAMES.get(normalized_name)
        or process_name.strip()
        or "Unknown app"
    )
