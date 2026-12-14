from __future__ import annotations

import unittest

from collectors.ipc_and_net_auditor import _display_app_name


class FakeProcess:
    def __init__(self, name: str, parent: FakeProcess | None = None) -> None:
        self._name = name
        self._parent = parent

    def name(self) -> str:
        return self._name

    def parent(self) -> FakeProcess | None:
        return self._parent


class ProcessAppNameTests(unittest.TestCase):
    def test_maps_node_runtime_to_known_parent_application(self) -> None:
        vscode = FakeProcess("Code.exe")
        terminal = FakeProcess("pwsh.exe", vscode)
        node = FakeProcess("node.exe", terminal)

        self.assertEqual(
            _display_app_name(node, "node.exe"),
            "Visual Studio Code (Node.js)",
        )

    def test_maps_known_executable_names(self) -> None:
        self.assertEqual(
            _display_app_name(FakeProcess("WhatsApp.exe"), "whatsapp.exe"),
            "WhatsApp",
        )

    def test_keeps_executable_for_unrecognized_process(self) -> None:
        self.assertEqual(
            _display_app_name(FakeProcess("node.exe"), "node.exe"),
            "node.exe",
        )


if __name__ == "__main__":
    unittest.main()
