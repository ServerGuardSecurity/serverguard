"""How the agent makes sure that it talks to Central. Linux only, no root needed."""

import threading
import tempfile
import sys
import time
import unittest

if sys.platform != "linux":
    raise unittest.SkipTest("the agent runs on Linux only (pwd, ping, journald)")
from http.server import HTTPServer
from pathlib import Path
from unittest import mock

from sg_agent.core import storage
from sg_agent.core.central import TOKEN_LIFETIME, Central
from tests import tls
from tests.test_agent import FakeCentral


class QuietServer(HTTPServer):
    def handle_error(self, request, client_address):
        pass  # refused handshakes are expected here


class AgentTlsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        patch = mock.patch.object(storage, "CONFIG_DIRECTORY", self.root / "etc")
        patch.start()
        self.addCleanup(patch.stop)

    def start(self, days=2):
        self.server = QuietServer(("127.0.0.1", 0), FakeCentral)
        self.server.requests, self.server.failing, self.server.configuration = [], set(), []
        self.server.watch = self.server.certificate = None
        self.server.token = "n" * 48
        self.pin = tls.secure(self.server, self.root, days=days)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def central(self, pin, **values):
        storage.write_json(
            storage.config_path(),
            {
                "central_api_url": f"https://127.0.0.1:{self.server.server_port}",
                "agent_token": "secret" * 8,
                "agent_token_since": int(time.time()),
                "certificate_sha256": pin,
                **values,
            },
        )
        return Central()

    def saved(self):
        return storage.read_json(storage.config_path())

    def test_known_certificate_is_accepted(self):
        self.start()
        with_colons = ":".join(self.pin[i : i + 2] for i in range(0, 64, 2)).upper()
        for pin in (self.pin, with_colons):
            self.central(pin).heartbeat({})
        self.assertEqual(len(self.server.requests), 2)

    def test_nothing_is_sent_to_an_unknown_server(self):
        self.start()
        for pin, old_switch in (
            ("0" * 64, {}),
            ("0" * 64, {"tls_verify": False}),
            ("", {}),
            ("", {"tls_verify": False}),
        ):
            with self.subTest(pin=pin, **old_switch), self.assertRaises(OSError) as caught:
                self.central(pin, **old_switch).heartbeat({})
            self.assertIn("CERTIFICATE_VERIFY_FAILED" if not pin else "unknown fingerprint", str(caught.exception))
        self.assertEqual(self.server.requests, [])

    def test_damaged_pin_does_not_switch_the_check_off(self):
        self.start()
        with self.assertRaises(ValueError):
            self.central("abc").heartbeat({})
        self.assertEqual(self.server.requests, [])

    def test_expired_certificate_is_refused_even_with_the_right_pin(self):
        self.start(days=-1)
        with self.assertRaises(OSError) as caught:
            self.central(self.pin).heartbeat({})
        self.assertIn("expired", str(caught.exception))
        self.assertEqual(self.server.requests, [])

    def test_plain_http_is_refused(self):
        self.start()
        with self.assertRaises(ValueError):
            self.central(self.pin, central_api_url="http://127.0.0.1:1").heartbeat({})

    def test_planned_replacement(self):
        self.start()
        central = self.central(self.pin)
        *_, following = tls.create(self.root, "server2")
        self.server.certificate = {"current": self.pin, "next": following}
        central.heartbeat({})
        self.assertEqual(self.saved()["certificate_sha256_next"], following)

        self.server.tls.load_cert_chain(self.root / "server2.crt", self.root / "server2.key")
        self.server.certificate = {"current": following, "next": None}
        with self.assertRaises(OSError):  # the old connection settings do not fit any more
            central.heartbeat({})
        central.heartbeat({})
        self.assertEqual(
            (self.saved()["certificate_sha256"], self.saved()["certificate_sha256_next"]), (following, None)
        )

    def test_unannounced_replacement_is_refused(self):
        self.start()
        central = self.central(self.pin)
        central.heartbeat({})
        tls.secure(self.server, self.root, "other")
        for _ in range(3):
            with self.assertRaises(OSError):
                central.heartbeat({})
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.saved()["certificate_sha256"], self.pin)

    def test_announcement_without_the_current_certificate_is_ignored(self):
        self.start()
        self.server.certificate = {"current": "1" * 64, "next": None}
        self.central(self.pin).heartbeat({})
        self.assertEqual(self.saved()["certificate_sha256"], self.pin)

    def test_token_is_renewed_only_when_old(self):
        self.start()
        self.server.certificate = {"current": self.pin, "next": None}
        self.central(self.pin).heartbeat({})
        self.assertEqual(self.saved()["agent_token"], "secret" * 8)
        self.central(self.pin, agent_token_since=int(time.time()) - TOKEN_LIFETIME - 1).heartbeat({})
        self.assertEqual(self.saved()["agent_token"], "n" * 48)
        self.assertEqual([path for path, _ in self.server.requests].count("rotate-token"), 1)


if __name__ == "__main__":
    unittest.main()
