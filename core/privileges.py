"""Report Windows privilege state without enabling elevated process access."""

from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivilegeStatus:
    """Describe the current process elevation and supported access level."""

    is_admin: bool
    message: str


def check_admin() -> PrivilegeStatus:
    """Return whether this process is running with an elevated Windows token."""
    if os.name != "nt":
        return PrivilegeStatus(False, "Windows-only checks are unavailable on this platform.")
    try:
        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError) as exc:
        return PrivilegeStatus(False, f"Could not determine elevation: {exc}")
    if elevated:
        return PrivilegeStatus(True, "Running elevated; process visibility may be broader.")
    return PrivilegeStatus(
        False,
        "Not elevated; protected-process details may be unavailable. No privilege is enabled.",
    )


def privilege_warning() -> str:
    """Return a concise limitation notice for non-elevated launches."""
    return check_admin().message
