import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from agent_server import ALLOWED_ORIGINS, LocalIntegrityHandler


class AgentCorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalIntegrityHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/status"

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


if __name__ == "__main__":
    unittest.main()
