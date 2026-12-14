import unittest
from types import SimpleNamespace
from unittest.mock import patch

import main


class MainProcessInventoryTests(unittest.TestCase):
    def test_inventory_is_reported_without_affecting_risk_score(self) -> None:
        environment = SimpleNamespace(findings=[], warnings=[], facts={})
        with (
            patch.object(main, "collect_environment", return_value=environment),
            patch.object(main, "audit_windows", return_value=[]),
            patch.object(main, "audit_process_modules", return_value=[]),
            patch.object(main, "audit_browsers", return_value=[]),
            patch.object(main, "audit_sockets", return_value=[]),
            patch.object(main, "audit_loaded_ui_automation", return_value=[]),
            patch.object(main, "audit_input_behavior", return_value=([], [])),
            patch.object(main, "audit_microphone_context", return_value=([], [])),
            patch.object(
                main,
                "collect_user_process_names",
                return_value=(["chrome.exe"], False),
            ),
            patch.object(
                main,
                "collect_visible_app_names",
                return_value=(["Google Chrome"], False),
            ),
        ):
            report = main.run_scan()

        self.assertEqual(report["device_context"]["background_processes"], ["chrome.exe"])
        self.assertEqual(report["device_context"]["running_apps"], ["Google Chrome"])
        self.assertFalse(report["background_process_inventory_incomplete"])
        self.assertFalse(report["running_app_inventory_incomplete"])
        self.assertEqual(report["integrity_score"], 0)
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
