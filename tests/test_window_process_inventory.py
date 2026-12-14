import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from collectors import window_process_auditor


class FakeProcess:
    def __init__(self, pid: int, name: str, executable: str | None) -> None:
        self.info = {"pid": pid, "name": name, "exe": executable}

    def name(self) -> str:
        return self.info["name"]

    def exe(self) -> str | None:
        return self.info["exe"]

    def parent(self) -> None:
        return None


class UserProcessInventoryTests(unittest.TestCase):
    def test_lists_unique_non_windows_process_names_without_own_process(self) -> None:
        processes = [
            FakeProcess(1, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
            FakeProcess(2, "chrome.exe", r"C:\Program Files\Chrome\chrome.exe"),
            FakeProcess(3, "CHROME.EXE", r"C:\Users\Person\AppData\chrome.exe"),
            FakeProcess(99, "scanner.exe", r"C:\Users\Person\scanner.exe"),
        ]
        with (
            patch.object(window_process_auditor.os, "name", "nt"),
            patch.object(window_process_auditor.os, "getpid", return_value=99),
            patch.dict(os.environ, {"WINDIR": r"C:\Windows"}),
            patch.object(window_process_auditor.psutil, "process_iter", return_value=processes),
        ):
            names, incomplete = window_process_auditor.collect_user_process_names()

        self.assertEqual(names, ["chrome.exe"])
        self.assertFalse(incomplete)

    def test_marks_inventory_incomplete_when_process_path_is_unavailable(self) -> None:
        process = FakeProcess(7, "unknown.exe", None)
        with (
            patch.object(window_process_auditor.os, "name", "nt"),
            patch.object(window_process_auditor.os, "getpid", return_value=99),
            patch.dict(os.environ, {"WINDIR": r"C:\Windows"}),
            patch.object(window_process_auditor.psutil, "process_iter", return_value=[process]),
        ):
            names, incomplete = window_process_auditor.collect_user_process_names()

        self.assertEqual(names, [])
        self.assertTrue(incomplete)

    def test_visible_app_inventory_excludes_background_services(self) -> None:
        windows = SimpleNamespace(
            EnumWindows=lambda callback, context: [
                callback(hwnd, context) for hwnd in (1, 2, 3, 4, 5)
            ],
            IsWindowVisible=lambda hwnd: hwnd != 4,
            GetWindowText=lambda hwnd: "" if hwnd == 5 else f"Window {hwnd}",
        )
        window_processes = SimpleNamespace(
            GetWindowThreadProcessId=lambda hwnd: (0, hwnd + 9)
        )
        processes = {
            10: FakeProcess(10, "Code.exe", r"C:\Program Files\Code\Code.exe"),
            11: FakeProcess(11, "WhatsApp.Root.exe", r"C:\Program Files\WhatsApp\WhatsApp.exe"),
            12: FakeProcess(12, "ms-teams.exe", r"C:\Program Files\Teams\Teams.exe"),
            13: FakeProcess(13, "UltraViewer_Service.exe", r"C:\Program Files\UltraViewer\Service.exe"),
            14: FakeProcess(14, "XboxService.exe", r"C:\Program Files\Xbox\Service.exe"),
        }

        with (
            patch.object(window_process_auditor.os, "name", "nt"),
            patch.object(window_process_auditor.os, "getpid", return_value=99),
            patch.dict(os.environ, {"WINDIR": r"C:\Windows"}),
            patch.dict(sys.modules, {"win32gui": windows, "win32process": window_processes}),
            patch.object(
                window_process_auditor.psutil,
                "Process",
                side_effect=lambda pid: processes[pid],
            ),
        ):
            names, incomplete = window_process_auditor.collect_visible_app_names()

        self.assertEqual(
            names,
            ["Microsoft Teams", "Visual Studio Code", "WhatsApp"],
        )
        self.assertFalse(incomplete)

    def test_visible_app_inventory_marks_inaccessible_window_processes(self) -> None:
        windows = SimpleNamespace(
            EnumWindows=lambda callback, context: callback(1, context),
            IsWindowVisible=lambda _: True,
            GetWindowText=lambda _: "Open app",
        )
        window_processes = SimpleNamespace(
            GetWindowThreadProcessId=lambda _: (0, 7)
        )

        with (
            patch.object(window_process_auditor.os, "name", "nt"),
            patch.object(window_process_auditor.os, "getpid", return_value=99),
            patch.dict(os.environ, {"WINDIR": r"C:\Windows"}),
            patch.dict(sys.modules, {"win32gui": windows, "win32process": window_processes}),
            patch.object(
                window_process_auditor.psutil,
                "Process",
                side_effect=window_process_auditor.psutil.AccessDenied(pid=7),
            ),
        ):
            names, incomplete = window_process_auditor.collect_visible_app_names()

        self.assertEqual(names, [])
        self.assertTrue(incomplete)


if __name__ == "__main__":
    unittest.main()
