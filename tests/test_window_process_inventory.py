import os
import unittest
from unittest.mock import patch

from collectors import window_process_auditor


class FakeProcess:
    def __init__(self, pid: int, name: str, executable: str | None) -> None:
        self.info = {"pid": pid, "name": name, "exe": executable}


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


if __name__ == "__main__":
    unittest.main()
