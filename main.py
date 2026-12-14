"""Standalone entry point for the local integrity and security posture scanner."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from collectors.browser_auditor import audit_browsers  # noqa: E402
from collectors.behavior_auditor import audit_input_behavior  # noqa: E402
from collectors.ipc_and_net_auditor import (  # noqa: E402
    audit_loaded_ui_automation,
    audit_microphone_context,
    audit_sockets,
)
from core.environment_gate import collect_environment  # noqa: E402
from collectors.window_process_auditor import (  # noqa: E402
    audit_process_modules,
    audit_windows,
    collect_user_process_names,
    collect_visible_app_names,
)


def _to_dict(item: Any) -> dict[str, Any]:
    """Normalize a Finding dataclass/object or dict into a plain dictionary."""
    if isinstance(item, dict):
        result = dict(item)
    elif hasattr(item, "to_dict"):
        result = item.to_dict()
    else:
        result = {
            "category": getattr(item, "category", "general"),
            "title": getattr(item, "title", "Observation"),
            "detail": getattr(item, "detail", ""),
            "severity": int(getattr(item, "severity", 0)),
            "pid": getattr(item, "pid", None),
            "profile": getattr(item, "profile", None),
            "evidence": getattr(item, "evidence", {}),
            "recommendation": getattr(item, "recommendation", ""),
        }

    if not str(result.get("detail") or "").strip():
        result["detail"] = "This item needs review before the exam."
    if not str(result.get("recommendation") or "").strip():
        result["recommendation"] = (
            "If you do not recognize this item, ask your exam support team how to resolve it."
        )
    return result


def run_scan() -> dict[str, Any]:
    """Run every read-only collector and compute an actionable integrity risk score."""
    raw_findings: list[Any] = []
    warnings: list[str] = []

    environment = collect_environment()
    raw_findings.extend(environment.findings)
    warnings.extend(environment.warnings)

    raw_findings.extend(audit_windows())
    raw_findings.extend(audit_process_modules())
    raw_findings.extend(audit_browsers())
    raw_findings.extend(audit_sockets())
    raw_findings.extend(audit_loaded_ui_automation())

    behavior_findings, behavior_warnings = audit_input_behavior()
    raw_findings.extend(behavior_findings)
    warnings.extend(behavior_warnings)

    mic_findings, mic_warnings = audit_microphone_context()
    raw_findings.extend(mic_findings)
    warnings.extend(mic_warnings)

    process_names, process_inventory_incomplete = collect_user_process_names()
    app_names, app_inventory_incomplete = collect_visible_app_names()
    if process_inventory_incomplete:
        warnings.append(
            "The process-name inventory is incomplete; some process paths were unavailable."
        )

    findings = [_to_dict(f) for f in raw_findings]
    findings.sort(key=lambda f: int(f.get("severity", 0)), reverse=True)
    actionable = [f for f in findings if int(f.get("severity", 0)) >= 4]
    score = min(100, sum(int(f.get("severity", 0)) for f in actionable))
    device_context = dict(environment.facts)
    device_context["background_processes"] = process_names
    device_context["running_apps"] = app_names

    return {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "integrity_score": score,
        "device_context": device_context,
        "background_process_inventory_incomplete": process_inventory_incomplete,
        "running_app_inventory_incomplete": app_inventory_incomplete,
        "warnings": warnings,
        "findings": findings,
    }


def print_clean_report(payload: dict[str, Any]) -> None:
    """Format scan findings into clear, non-technical issues and fix instructions."""
    score = int(payload.get("integrity_score", 0))
    findings: list[dict[str, Any]] = payload.get("findings", [])

    snapshot: dict[str, Any] = payload.get("device_context", {})

    actionable = [f for f in findings if int(f.get("severity", 0)) >= 4]
    informational = [f for f in findings if 0 < int(f.get("severity", 0)) < 4]

    if score >= 25 or any(int(f.get("severity", 0)) >= 10 for f in actionable):
        verdict = "HIGH RISK — Action Required"
    elif actionable:
        verdict = "REVIEW NEEDED — Minor Issues Found"
    else:
        verdict = "CLEAN — Device Ready"

    print("\n" + "=" * 62)
    print(f"  DEVICE INTEGRITY REPORT  |  Status: {verdict}")
    print(f"  Risk Score: {score}/100  (Lower is better)")
    print("=" * 62)

    if snapshot:
        print("\n[1] DEVICE & DISPLAY CHECK")
        print(f"  • Device Model     : {snapshot.get('system_model', 'Unknown')}")
        extra_display = snapshot.get("active_display_paths", 1) > 1
        print(
            f"  • Monitors Active  : {snapshot.get('monitor_count', 1)} "
            f"(Mirroring/Extra: {'YES - Disconnect extra screen' if extra_display else 'No'})"
        )
        print(
            f"  • Remote Desktop   : {'ACTIVE (Close RDP/AnyDesk)' if snapshot.get('rdp_active') else 'Clean (Local session)'}"
        )
        print(
            f"  • Secure Boot      : {'Enabled' if snapshot.get('secure_boot') == 1 else 'Disabled (Enable in BIOS if required)'}"
        )
        print(
            f"  • Memory Integrity : {'Enabled' if snapshot.get('hvci') == 1 else 'Disabled'}"
        )

    print(f"\n[2] ISSUES FOUND ({len(actionable)})")
    if not actionable:
        print("  No suspicious overlays, screen-capture tools, or risky extensions detected.")
    else:
        for idx, item in enumerate(actionable, start=1):
            sev = int(item.get("severity", 0))
            level = "CRITICAL" if sev >= 10 else ("WARNING" if sev >= 6 else "NOTICE")
            print(f"\n  {idx}. [{level}] {item.get('title')}")
            print(f"     What is wrong : {item.get('detail')}")
            print(f"     How to fix    : {item.get('recommendation')}")

    if informational:
        print(
            f"\n[3] BACKGROUND NOTES ({len(informational)} low-severity items hidden; use --json to view)"
        )

    process_names = snapshot.get("background_processes", [])
    print("\n[4] NON-WINDOWS PROCESS INVENTORY (informational; no score impact)")
    if process_names:
        print(f"  • Accessible process names: {len(process_names)}")
        for name in process_names:
            print(f"    - {name}")
    else:
        print("  No accessible non-Windows process names were reported.")
    if payload.get("background_process_inventory_incomplete"):
        print("  • Inventory may be incomplete because some process paths were unavailable.")

    print("\n" + "=" * 62 + "\n")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only local integrity and security posture scanner."
    )
    parser.add_argument(
        "--cli-scan",
        action="store_true",
        help="Run a single read-only scan (default behavior).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output raw JSON instead of the human-readable summary.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    payload = run_scan()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print_clean_report(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())