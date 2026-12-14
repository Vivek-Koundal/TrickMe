"""Audit visible windows and process-loaded modules using read-only APIs."""

from __future__ import annotations

import ctypes
import ntpath
from ctypes import wintypes
import os
import queue
import re
import threading
from pathlib import Path
from typing import Any

import psutil

from collectors.process_identity import display_process_name
from core.models import Finding

WDA_MONITOR = 0x01
WDA_EXCLUDEFROMCAPTURE = 0x11
WS_EX_TOPMOST = 0x00000008
WS_EX_TRANSPARENT = 0x00000020
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000

OVERLAY_SCRIPT_HOSTS = {
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "autohotkey.exe",
}

MODULE_PATTERNS = (
    ("mss screen-capture library", re.compile(r"(?:^|[\\/])mss(?:[\\/.]|$)", re.IGNORECASE)),
    ("dxcam screen-capture library", re.compile(r"dxcam", re.IGNORECASE)),
    ("pyautogui input-automation", re.compile(r"pyautogui", re.IGNORECASE)),
    ("pynput input-automation", re.compile(r"pynput", re.IGNORECASE)),
    ("screen_capture module", re.compile(r"screen_capture", re.IGNORECASE)),
    ("input_inject module", re.compile(r"input_inject", re.IGNORECASE)),
)


def _get_window_display_affinity(hwnd: int) -> int:
    """Read GetWindowDisplayAffinity via user32 ctypes (not exposed in pywin32)."""
    affinity = wintypes.DWORD(0)
    ok = ctypes.windll.user32.GetWindowDisplayAffinity(
        wintypes.HWND(hwnd), ctypes.byref(affinity)
    )
    return int(affinity.value) if ok else 0


def _native_signature(path: str) -> tuple[bool | None, str]:
    """Verify a file using the optional local WinVerifyTrust helper."""
    dll_path = Path(__file__).resolve().parents[1] / "native" / "native_guard.dll"
    if not dll_path.is_file():
        return None, "native helper not built"
    try:
        library = ctypes.WinDLL(str(dll_path))
        verify = library.VerifyFileSignature
        verify.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_long)]
        verify.restype = ctypes.c_int
        status = ctypes.c_long()
        trusted = bool(verify(path, ctypes.byref(status)))
        return trusted, f"WinVerifyTrust status 0x{status.value & 0xFFFFFFFF:08X}"
    except (AttributeError, OSError) as exc:
        return None, f"signature helper unavailable: {exc}"


def _inspect_hwnd(hwnd: int) -> Finding | None:
    """Inspect a single HWND for anti-capture flags or script/stealth overlay styles."""
    if os.name != "nt":
        return None
    try:
        import win32con
        import win32gui
        import win32process

        if not win32gui.IsWindowVisible(hwnd):
            return None

        affinity = _get_window_display_affinity(hwnd)
        style = int(win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE))
        _, pid = win32process.GetWindowThreadProcessId(hwnd)

        try:
            proc = psutil.Process(int(pid))
            proc_name = proc.name()
            proc_exe = (proc.exe() or "").lower()
        except Exception:
            proc_name = f"PID {pid}"
            proc_exe = ""

        try:
            title = win32gui.GetWindowText(hwnd)[:160] or "(Untitled Overlay)"
        except Exception:
            title = "(Untitled Overlay)"

        is_topmost = bool(style & WS_EX_TOPMOST)
        is_stealth_style = bool(
            style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT)
        )
        is_script_or_user_app = (
            proc_name.lower() in OVERLAY_SCRIPT_HOSTS or "\\users\\" in proc_exe
        )

        # Check capture exclusion before filtering the owning process.
        if affinity in (WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR):
            return Finding(
                category="window",
                title=f"Capture-excluded stealth window detected ({proc_name})",
                detail=f"'{title}' from {proc_name} is hidden from screen capture, so the exam view may not show everything on the screen.",
                severity=12,
                pid=int(pid),
                evidence={
                    "process_name": proc_name,
                    "hwnd": hex(hwnd),
                    "window_title": title,
                    "display_affinity": affinity,
                    "extended_style": hex(style),
                },
                recommendation=f"Close '{proc_name}' and remove any setting or tool that hides its window from screen sharing before starting the exam.",
            )

        if int(pid) == os.getpid() or proc_exe.startswith(
            (r"c:\windows\system32", r"c:\windows\explorer.exe")
        ):
            return None

        if is_topmost and is_stealth_style and is_script_or_user_app:
            return Finding(
                category="window",
                title=f"Always-on-top overlay window detected ({proc_name})",
                detail=f"'{title}' from {proc_name} stays above other windows and may cover or hide part of the exam screen.",
                severity=10,
                pid=int(pid),
                evidence={
                    "process_name": proc_name,
                    "executable": proc_exe,
                    "hwnd": hex(hwnd),
                    "window_title": title,
                    "extended_style": hex(style),
                },
                recommendation=f"Close '{proc_name}' and turn off its always-on-top or floating-window feature before starting the exam.",
            )
    except Exception:
        return None
    return None


def audit_windows() -> list[Finding]:
    """Find visible windows using capture exclusion or overlay window styles."""
    findings: list[Finding] = []
    if os.name != "nt":
        return findings
    try:
        import win32gui
    except ImportError:
        return []

    def inspect(hwnd: int, _: Any) -> bool:
        finding = _inspect_hwnd(hwnd)
        if finding is not None:
            findings.append(finding)
        return True

    try:
        win32gui.EnumWindows(inspect, None)
    except Exception:
        pass
    return findings


def audit_process_modules() -> list[Finding]:
    """Inspect accessible process module paths for known automation/capture markers."""
    findings: list[Finding] = []
    for process in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = process.info
            exe = (info.get("exe") or "").lower()
            if exe.startswith(r"c:\windows\system32"):
                continue

            paths = [item.path for item in process.memory_maps(grouped=True)]
            cmd_args = [str(arg) for arg in (info.get("cmdline") or [])]

            matches: list[str] = []
            for label, pattern in MODULE_PATTERNS:
                if any(pattern.search(p) for p in paths) or any(
                    pattern.search(arg) for arg in cmd_args
                ):
                    matches.append(label)

            if not matches:
                continue

            executable = info.get("exe") or ""
            trusted, trust_detail = (
                _native_signature(executable)
                if executable
                else (None, "executable path unavailable")
            )
            proc_name = info.get("name") or "Unknown process"
            findings.append(
                Finding(
                    category="process",
                    title=f"Screen-capture or auto-typing tool running ({proc_name})",
                    detail=f"{proc_name} is running a component commonly used to capture the screen or automate typing.",
                    severity=8 if trusted is False else 6,
                    pid=int(info["pid"]),
                    evidence={
                        "process_name": proc_name,
                        "executable": executable,
                        "matched_markers": matches,
                        "signature_trusted": trusted,
                        "signature_check": trust_detail,
                    },
                    recommendation=f"Close {proc_name}, or turn off its screen-capture and typing-automation features, for the exam.",
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return findings


def collect_user_process_names() -> tuple[list[str], bool]:
    """Return unique names for accessible processes outside the Windows directory."""
    if os.name != "nt":
        return [], True

    windows_dir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if not windows_dir:
        return [], True

    normalized_windows_dir = ntpath.normcase(ntpath.normpath(windows_dir))
    names: dict[str, str] = {}
    incomplete = False

    for process in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = process.info
            name = info.get("name")
            executable = info.get("exe")
            if not name or int(info.get("pid", -1)) == os.getpid():
                continue
            if not executable:
                incomplete = True
                continue

            normalized_executable = ntpath.normcase(ntpath.normpath(executable))
            try:
                if ntpath.commonpath(
                    [normalized_windows_dir, normalized_executable]
                ) == normalized_windows_dir:
                    continue
            except ValueError:
                incomplete = True
                continue

            names.setdefault(name.casefold(), name)
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError,
            ValueError,
        ):
            incomplete = True

    return sorted(names.values(), key=str.casefold), incomplete


def collect_visible_app_names() -> tuple[list[str], bool]:
    """Return app labels for accessible visible top-level windows."""
    if os.name != "nt":
        return [], True

    try:
        import win32gui
        import win32process
    except ImportError as exc:
        raise RuntimeError("Visible app inventory requires pywin32.") from exc

    windows_dir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if not windows_dir:
        return [], True
    normalized_windows_dir = ntpath.normcase(ntpath.normpath(windows_dir))
    process_ids: set[int] = set()
    incomplete = False

    def collect_window(hwnd: int, _: Any) -> bool:
        nonlocal incomplete
        try:
            if not win32gui.IsWindowVisible(hwnd) or not win32gui.GetWindowText(hwnd).strip():
                return True
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            if pid > 0 and pid != os.getpid():
                process_ids.add(int(pid))
        except Exception:
            incomplete = True
        return True

    try:
        win32gui.EnumWindows(collect_window, None)
    except Exception:
        return [], True

    names: dict[str, str] = {}
    for pid in process_ids:
        try:
            process = psutil.Process(pid)
            name = process.name()
            executable = process.exe()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except (psutil.AccessDenied, OSError):
            incomplete = True
            continue
        if not name or not executable:
            incomplete = True
            continue

        normalized_executable = ntpath.normcase(ntpath.normpath(executable))
        try:
            if (
                ntpath.commonpath([normalized_windows_dir, normalized_executable])
                == normalized_windows_dir
            ):
                continue
        except ValueError:
            incomplete = True
            continue

        app_name = display_process_name(name, process)
        names.setdefault(app_name.casefold(), app_name)

    return sorted(names.values(), key=str.casefold), incomplete


class WindowEventWatcher:
    """Publish real-time window-show/foreground events and stealth-overlay alerts."""

    EVENT_SYSTEM_FOREGROUND = 0x0003
    EVENT_OBJECT_SHOW = 0x8002
    WINEVENT_OUTOFCONTEXT = 0x0000
    WM_QUIT = 0x0012

    def __init__(self, event_queue: queue.Queue[dict[str, Any]]) -> None:
        self._queue = event_queue
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None
        self._stop = threading.Event()

    def start(self) -> None:
        if os.name != "nt" or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="IntegrityWindowEvents", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if os.name == "nt" and self._thread_id:
            try:
                ctypes.windll.user32.PostThreadMessageW(
                    self._thread_id, self.WM_QUIT, 0, 0
                )
            except OSError:
                pass

    def _run(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        message = wintypes.MSG()
        user32.PeekMessageW(ctypes.byref(message), None, 0, 0, 0)
        self._thread_id = int(kernel32.GetCurrentThreadId())
        callback_type = ctypes.WINFUNCTYPE(
            None,
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.HWND,
            wintypes.LONG,
            wintypes.LONG,
            wintypes.DWORD,
            wintypes.DWORD,
        )

        def on_event(
            _hook: int,
            event: int,
            hwnd: int,
            _object_id: int,
            _child_id: int,
            _thread: int,
            _event_time: int,
        ) -> None:
            if self._stop.is_set():
                return
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            stealth_finding = _inspect_hwnd(int(hwnd))
            try:
                payload: dict[str, Any] = {
                    "type": "window_event",
                    "event": int(event),
                    "pid": int(pid.value),
                }
                if stealth_finding is not None:
                    payload["alert"] = stealth_finding
                self._queue.put_nowait(payload)
            except queue.Full:
                pass

        callback = callback_type(on_event)
        handles = []
        for event_id in (self.EVENT_OBJECT_SHOW, self.EVENT_SYSTEM_FOREGROUND):
            handle = user32.SetWinEventHook(
                event_id,
                event_id,
                None,
                callback,
                0,
                0,
                self.WINEVENT_OUTOFCONTEXT,
            )
            if handle:
                handles.append(handle)
        if not handles:
            return
        while not self._stop.is_set() and user32.GetMessageW(
            ctypes.byref(message), None, 0, 0
        ) > 0:
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))
        for handle in handles:
            user32.UnhookWinEvent(handle)
        self._thread_id = None