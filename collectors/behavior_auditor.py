"""Expose the privacy boundary for input-behavior checks."""

from __future__ import annotations

from core.models import Finding


def audit_input_behavior() -> tuple[list[Finding], list[str]]:
    """Explicitly skip key cadence and clipboard capture to avoid sensitive monitoring."""
    return [], [
        "Keystroke dwell/flight timing and clipboard burst monitoring are disabled "
        "by design; no keys, clipboard contents, or behavioral biometrics are collected."
    ]
