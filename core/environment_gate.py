"""Read Windows security, virtualization, display topology, and hardware context."""

from __future__ import annotations

import ctypes
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.models import Finding

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

QDC_ONLY_ACTIVE_PATHS = 0x00000002
SM_REMOTESESSION = 0x1000
SM_CMONITORS = 80
VM_KEYWORDS = ("vmware", "virtualbox", "qemu", "kvm", "hyper-v", "xen", "parallels")
CAPTURE_KEYWORDS = ("hdmi capture", "usb video", "elgato", "avermedia", "miracast", "indirect display")


@dataclass(frozen=True)
class EnvironmentSnapshot:
    """Contain environment facts gathered from read-only system interfaces."""

    facts: dict[str, Any]
    findings: list[Finding]
    warnings: list[str]


def _registry_dword(path: str, name: str) -> int | None:
    """Read one DWORD registry value, returning None when unavailable."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
        return int(value)
    except (OSError, ValueError, TypeError):
        return None


def _query_powershell_lines(ps_script: str) -> tuple[list[str], str | None]:
    """Run a bounded read-only PowerShell query and return non-empty lines."""
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        ps_script,
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=8, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], str(exc)
    if result.returncode:
        detail = result.stderr.strip() or f"PowerShell exited with {result.returncode}."
        return [], detail
    return [line.strip() for line in result.stdout.splitlines() if line.strip()], None


def _check_native_guard() -> dict[str, Any]:
    """Call optional native_guard.dll for anti-debug and RDTSC hypervisor timing."""
    dll_path = Path(__file__).resolve().parents[1] / "native" / "native_guard.dll"
    if not dll_path.is_file():
        return {"available": False}
    try:
        lib = ctypes.WinDLL(str(dll_path))
        debugger = 0
        cpuid_cycles = 0
        if hasattr(lib, "CheckDebuggerPresent"):
            lib.CheckDebuggerPresent.restype = ctypes.c_int
            debugger = int(lib.CheckDebuggerPresent())
        if hasattr(lib, "MeasureCpuidLatency"):
            lib.MeasureCpuidLatency.restype = ctypes.c_ulonglong
            cpuid_cycles = int(lib.MeasureCpuidLatency())
        return {
            "available": True,
            "debugger_present": bool(debugger),
            "cpuid_avg_cycles": cpuid_cycles,
        }
    except OSError as exc:
        return {"available": False, "error": str(exc)}


def collect_environment() -> EnvironmentSnapshot:
    """Collect security posture, virtualization, display topology, and device context."""
    facts: dict[str, Any] = {}
    findings: list[Finding] = []
    warnings: list[str] = []

    if os.name != "nt":
        return EnvironmentSnapshot(
            {"platform": os.name},
            [],
            ["Windows environment checks are unavailable on this platform."],
        )

    # 1. Firmware & Kernel Integrity Posture
    facts["secure_boot"] = _registry_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    facts["hvci"] = _registry_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios"
        r"\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    if facts["secure_boot"] == 0:
        findings.append(
            Finding(
                category="environment",
                title="Secure Boot is disabled",
                detail="The device's startup protection is turned off.",
                severity=5,
                recommendation="Ask your device administrator whether Secure Boot is required, then enable it in the device's firmware settings if needed.",
            )
        )
    if facts["hvci"] == 0:
        findings.append(
            Finding(
                category="environment",
                title="Memory integrity (HVCI) is disabled",
                detail="A Windows memory-protection feature is turned off.",
                severity=3,
                recommendation="Open Windows Security, check Device security, and enable Memory integrity if your exam requires it.",
            )
        )

    # 2. Virtualization (SMBIOS + RDTSC Timing) & Debugger Check
    native_info = _check_native_guard()
    facts["native_guard"] = native_info
    if native_info.get("debugger_present"):
        findings.append(
            Finding(
                category="environment",
                title="Debugger attached to scanner process",
                detail="A software inspection tool is attached to the integrity checker.",
                severity=12,
                recommendation="Close the software inspection or development tool and run the integrity check again.",
            )
        )

    avg_cycles = native_info.get("cpuid_avg_cycles", 0)
    if avg_cycles and avg_cycles > 250:
        findings.append(
            Finding(
                category="environment",
                title="Elevated CPUID instruction latency (possible hypervisor)",
                detail="The device is taking longer than expected to report its hardware details, which can happen in a virtual machine.",
                severity=8,
                evidence={"cpuid_avg_cycles": avg_cycles},
                recommendation="If possible, take the exam on a standard physical device rather than a virtual machine.",
            )
        )

    hw_lines, hw_err = _query_powershell_lines(
        "(Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty Manufacturer), "
        "(Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty Model)"
    )
    if hw_err:
        warnings.append(f"Hardware model query unavailable: {hw_err}")
    else:
        hw_str = " ".join(hw_lines)
        facts["system_model"] = hw_str
        if any(k in hw_str.lower() for k in VM_KEYWORDS):
            findings.append(
                Finding(
                    category="environment",
                    title="Virtual Machine environment detected",
                    detail="The device appears to be running inside a virtual computer rather than directly on physical hardware.",
                    severity=10,
                    evidence={"system_model": hw_str},
                    recommendation="If possible, use a standard physical device for the exam.",
                )
            )

    # 3. Display Topology, Cloned Outputs & Remote Desktop Session
    user32 = ctypes.windll.user32
    is_rdp = bool(user32.GetSystemMetrics(SM_REMOTESESSION))
    monitor_count = int(user32.GetSystemMetrics(SM_CMONITORS))
    num_paths = ctypes.c_uint32(0)
    num_modes = ctypes.c_uint32(0)
    user32.GetDisplayConfigBufferSizes(
        QDC_ONLY_ACTIVE_PATHS, ctypes.byref(num_paths), ctypes.byref(num_modes)
    )
    active_paths = int(num_paths.value)

    facts["rdp_active"] = is_rdp
    facts["monitor_count"] = monitor_count
    facts["active_display_paths"] = active_paths

    if is_rdp:
        findings.append(
            Finding(
                category="environment",
                title="Active Remote Desktop (RDP) session detected",
                detail="Someone is viewing or controlling this desktop through a remote connection.",
                severity=10,
                recommendation="End the remote desktop or remote-control session and continue from the device directly.",
            )
        )
    if monitor_count > 1 or active_paths > 1:
        findings.append(
            Finding(
                category="environment",
                title="Multiple or mirrored display outputs active",
                detail=f"The device has {monitor_count} display(s) connected; the exam may require only one.",
                severity=7,
                evidence={"monitor_count": monitor_count, "active_display_paths": active_paths},
                recommendation="Disconnect extra or mirrored displays if your exam rules require a single screen.",
            )
        )

    # 4. PnP Cameras & External HDMI/USB Capture Adapters
    pnp_lines, pnp_err = _query_powershell_lines(
        "Get-PnpDevice -Status OK -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Class -in @('Camera', 'Image', 'Media', 'Monitor') } | "
        "Select-Object -ExpandProperty FriendlyName"
    )
    if pnp_err:
        warnings.append(f"PnP device inventory unavailable: {pnp_err}")
    else:
        facts["media_and_display_devices"] = pnp_lines[:30]
        capture_hits = [
            dev for dev in pnp_lines if any(k in dev.lower() for k in CAPTURE_KEYWORDS)
        ]
        if capture_hits:
            findings.append(
                Finding(
                    category="device",
                    title="External video capture or virtual display adapter detected",
                    detail="An external video-capture or virtual-display device is connected.",
                    severity=8,
                    evidence={"devices": capture_hits},
                    recommendation="Disconnect the listed capture or virtual-display device before starting the exam.",
                )
            )

    return EnvironmentSnapshot(facts, findings, warnings)