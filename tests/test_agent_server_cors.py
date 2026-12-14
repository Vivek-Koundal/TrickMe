import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import agent_server
from agent_server import ALLOWED_ORIGINS, LocalIntegrityHandler


class AgentCorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalIntegrityHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/status"
        cls.browser_url = f"http://127.0.0.1:{cls.server.server_port}/browser-tabs"

    def setUp(self) -> None:
        with agent_server._LOCK:
            agent_server._LATEST_REPORT = {
                "status": "ok",
                "started_at": "2026-01-01T12:00:00+00:00",
                "integrity_score": 8,
                "device_context": {
                    "background_processes": [
                        "Code.exe",
                        "WhatsApp.Root.exe",
                        "ms-teams.exe",
                        "node.exe",
                        "private-app.exe",
                        "UltraViewer_Service.exe",
                        "XboxService.exe",
                        "XboxPcAppFT.exe",
                        r"C:\Users\Person\private-app.exe",
                    ],
                    "running_apps": [
                        "Visual Studio Code",
                        "WhatsApp",
                        "Microsoft Teams",
                        "private-app.exe",
                        r"C:\Users\Person\private-app.exe",
                    ],
                },
                "background_process_inventory_incomplete": True,
                "running_app_inventory_incomplete": True,
                "warnings": ["private scanner warning"],
                "findings": [
                    {
                        "severity": 8,
                        "title": "Review this app",
                        "detail": "A relevant scanner finding.",
                        "recommendation": "Close it if unneeded.",
                        "pid": 42,
                        "evidence": {"executable": r"C:\Users\Person\private-app.exe"},
                    },
                    {
                        "category": "network",
                        "severity": 5,
                        "title": "Non-browser process has an active network socket",
                        "detail": "node.exe is listen (127.0.0.1:5173 -> :0).",
                        "recommendation": "Close this app if you do not recognize it.",
                        "evidence": {
                            "process_name": "node.exe",
                            "app_name": "Visual Studio Code (Node.js)",
                            "local": "127.0.0.1:5173",
                        },
                    },
                    {
                        "category": "network",
                        "severity": 4,
                        "title": "Non-browser process has an active network socket",
                        "detail": "node.exe is established (::1:5173 -> ::1:54155).",
                        "recommendation": "Close this app if you do not recognize it.",
                        "evidence": {
                            "process_name": "node.exe",
                            "app_name": "Visual Studio Code (Node.js)",
                            "local": "::1:5173",
                        },
                    },
                    {"severity": 2, "title": "Low priority note"},
                ],
            }
            agent_server._BROWSER_ACTIVITY = {
                "sites": [{"provider": "Gemini", "domain": "gemini.google.com"}],
                "observed_at": "2026-01-01T12:00:00+00:00",
                "received_monotonic": agent_server.time.monotonic(),
            }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_trusted_origin_gets_cors_access(self) -> None:
        origin = next(iter(ALLOWED_ORIGINS))
        request = Request(self.url, headers={"Origin": origin})

        with urlopen(request) as response:
            self.assertEqual(
                response.headers.get("Access-Control-Allow-Origin"), origin
            )
            self.assertEqual(response.headers.get("Vary"), "Origin")

    def test_local_vite_origin_gets_cors_access(self) -> None:
        for origin in (
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ):
            with self.subTest(origin=origin):
                request = Request(self.url, headers={"Origin": origin})
                with urlopen(request) as response:
                    self.assertEqual(
                        response.headers.get("Access-Control-Allow-Origin"), origin
                    )

    def test_portal_origin_receives_only_actionable_summary(self) -> None:
        origin = "https://trickme-web.vercel.app"
        request = Request(self.url, headers={"Origin": origin})

        with urlopen(request) as response:
            report = json.loads(response.read())

        self.assertEqual(
            report,
            {
                "status": "ok",
                "started_at": "2026-01-01T12:00:00+00:00",
                "integrity_score": 8,
                "findings": [
                    {
                        "severity": 8,
                        "title": "Review this app",
                        "detail": "A relevant scanner finding.",
                        "recommendation": "Close it if unneeded.",
                    },
                    {
                        "severity": 5,
                        "title": "Active network connection: Visual Studio Code (Node.js)",
                        "detail": "This app is using an active network connection.",
                        "recommendation": "Close this app if you do not recognize it.",
                    },
                ],
                "running_apps": [
                    "Microsoft Teams",
                    "private-app.exe",
                    "Visual Studio Code",
                    "WhatsApp",
                ],
                "running_apps_incomplete": True,
                "ai_activity": {
                    "monitor_active": True,
                    "providers": ["Gemini"],
                },
            },
        )
        self.assertNotIn("gemini.google.com", json.dumps(report))
        self.assertNotIn("127.0.0.1:5173", json.dumps(report))
        self.assertNotIn("::1:5173", json.dumps(report))
        self.assertNotIn("54155", json.dumps(report))
        self.assertNotIn(r"C:\Users\Person", json.dumps(report))
        self.assertNotIn('"pid"', json.dumps(report))
        self.assertNotIn("device_context", report)
        self.assertEqual(
            sum(
                finding["title"].startswith("Active network connection:")
                for finding in report["findings"]
            ),
            1,
        )

    def test_local_status_keeps_full_report_and_browser_observations(self) -> None:
        with urlopen(self.url) as response:
            report = json.loads(response.read())

        self.assertEqual(
            report["device_context"]["background_processes"],
            [
                "Code.exe",
                "WhatsApp.Root.exe",
                "ms-teams.exe",
                "node.exe",
                "private-app.exe",
                "UltraViewer_Service.exe",
                "XboxService.exe",
                "XboxPcAppFT.exe",
                r"C:\Users\Person\private-app.exe",
            ],
        )
        self.assertEqual(
            report["device_context"]["running_apps"],
            [
                "Visual Studio Code",
                "WhatsApp",
                "Microsoft Teams",
                "private-app.exe",
                r"C:\Users\Person\private-app.exe",
            ],
        )
        self.assertEqual(
            report["browser_activity"]["sites"],
            [{"provider": "Gemini", "domain": "gemini.google.com"}],
        )

    def test_untrusted_origin_does_not_get_cors_access(self) -> None:
        request = Request(
            self.url, headers={"Origin": "https://untrusted.example"}
        )

        with urlopen(request) as response:
            self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))
            self.assertEqual(response.headers.get("Vary"), "Origin")

    def test_trusted_origin_can_preflight_local_network_access(self) -> None:
        origin = next(iter(ALLOWED_ORIGINS))
        request = Request(
            self.url,
            method="OPTIONS",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Private-Network": "true",
            },
        )

        with urlopen(request) as response:
            self.assertEqual(response.status, 204)
            self.assertEqual(
                response.headers.get("Access-Control-Allow-Origin"), origin
            )
            self.assertEqual(
                response.headers.get("Access-Control-Allow-Private-Network"),
                "true",
            )

    def test_untrusted_origin_cannot_preflight_local_network_access(self) -> None:
        request = Request(
            self.url,
            method="OPTIONS",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Private-Network": "true",
            },
        )

        with urlopen(request) as response:
            self.assertEqual(response.status, 204)
            self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))
            self.assertIsNone(
                response.headers.get("Access-Control-Allow-Private-Network")
            )

    def test_extension_reports_hostname_only_activity(self) -> None:
        request = Request(
            self.browser_url,
            data=json.dumps(
                {
                    "sites": [
                        {"provider": "Gemini", "domain": "Gemini.Google.com"},
                        {"provider": "Gemini", "domain": "gemini.google.com"},
                    ]
                }
            ).encode("utf-8"),
            headers={
                "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "Content-Type": "text/plain",
            },
            method="POST",
        )

        with urlopen(request) as response:
            self.assertEqual(response.status, 204)

        with urlopen(self.url) as response:
            activity = json.loads(response.read())["browser_activity"]
        self.assertTrue(activity["monitor_active"])
        self.assertEqual(
            activity["sites"],
            [{"provider": "Gemini", "domain": "gemini.google.com"}],
        )

    def test_web_origin_cannot_post_browser_activity(self) -> None:
        request = Request(
            self.browser_url,
            data=b'{"sites":[]}',
            headers={"Origin": "https://trickme-web.vercel.app"},
            method="POST",
        )

        with self.assertRaises(HTTPError) as error:
            urlopen(request)
        self.assertEqual(error.exception.code, 403)
        error.exception.close()

    def test_invalid_site_domain_is_rejected(self) -> None:
        request = Request(
            self.browser_url,
            data=b'{"sites":[{"provider":"Gemini","domain":"gemini.google.com/path"}]}',
            headers={
                "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "Content-Type": "text/plain",
            },
            method="POST",
        )

        with self.assertRaises(HTTPError) as error:
            urlopen(request)
        self.assertEqual(error.exception.code, 400)
        error.exception.close()

    def test_tab_metadata_is_rejected(self) -> None:
        request = Request(
            self.browser_url,
            data=(
                b'{"sites":[{"provider":"Gemini","domain":"gemini.google.com",'
                b'"title":"private tab title"}]}'
            ),
            headers={
                "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "Content-Type": "text/plain",
            },
            method="POST",
        )

        with self.assertRaises(HTTPError) as error:
            urlopen(request)
        self.assertEqual(error.exception.code, 400)
        error.exception.close()


if __name__ == "__main__":
    unittest.main()
