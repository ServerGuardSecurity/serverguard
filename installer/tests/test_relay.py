"""The relay between agents. No database, no Linux: real sockets on this machine."""

import socket
import sys
import tempfile
import time
import unittest
import urllib.error
import uuid
from pathlib import Path
from unittest import mock

from sg_agent.core import relay, storage

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))
try:
    import relay_api
except ImportError:  # fastapi or psycopg is not installed
    relay_api = None

MESH = "11" * 32


class FakeCentralLink:
    """The part of sg_agent.core.central.Central the relay uses."""

    def __init__(self, reachable: bool) -> None:
        self.reachable = reachable
        self.config = {"central_api_url": "https://127.0.0.1:1"}
        self.failures, self.last_error, self.relay = 0, None, None
        self.received: list[dict] = []

    def call(self, path: str, payload: dict) -> dict:
        if not self.reachable:
            raise urllib.error.URLError("no route")
        self.received.append(payload)
        return {"success": True}


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class RelayTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        patcher = mock.patch.object(storage, "STATE_DIRECTORY", Path(directory.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        from sg_agent.core.module import Context
        from sg_agent.modules.relay import Relay

        self.make = lambda central: Relay("relay", Context(central, mock.Mock(), lambda _: True))
        self.keys = {name: str(uuid.uuid4().int % 10) * 64 for name in "ABC"}
        self.ids = {name: str(uuid.uuid4()) for name in "ABC"}
        self.ports = {name: free_port() for name in "ABC"}

    def server(self, name: str, reachable: bool, *peers: str):
        module = self.make(FakeCentralLink(reachable))
        module.context.central.relay = {
            "enabled": True,
            "port": self.ports[name],
            "server": self.ids[name],
            "key": self.keys[name],
            "mesh_key": MESH,
            "peers": [{"id": self.ids[p], "address": "127.0.0.1", "port": self.ports[p]} for p in peers],
        }
        module.learn()
        module.listen()
        self.addCleanup(module.close)
        return module

    def packet(self, name="A"):
        report = {"id": str(uuid.uuid4()), "server": self.ids[name], "sent_at": int(time.time()), "stage": "timeout"}
        return {"report": report, "mac": relay.sign(self.keys[name], report), "hops": []}

    def test_the_report_goes_along_the_chain(self):
        first = self.server("A", False, "B")
        second = self.server("B", False, "A", "C")  # A is skipped: the report comes from there
        third = self.server("C", True)
        path, attempts = relay.pass_on(first.config, self.packet(), relay.BUDGET_SECONDS, time.monotonic)
        self.assertEqual((path, attempts), ([self.ids["B"], self.ids["C"]], []))
        (received,) = third.context.central.received
        hops = received["hops"]
        self.assertEqual([hop["server"] for hop in hops], path)
        self.assertTrue(hops[0]["problem"]["stage"])  # B says why it could not itself
        self.assertIsNone(hops[1]["problem"])
        self.assertFalse(second.context.central.received)
        # Every signature holds.
        previous = received["mac"]
        for name, hop in zip("BC", hops, strict=True):
            body = {"server": hop["server"], "problem": hop["problem"], "previous": previous}
            self.assertTrue(relay.verified(self.keys[name], body, hop["mac"]))
            previous = hop["mac"]

    def test_nobody_reaches_central_and_there_is_no_loop(self):
        first = self.server("A", False, "B")
        self.server("B", False, "C", "A")
        self.server("C", False, "A", "B")
        path, attempts = relay.pass_on(first.config, self.packet(), relay.BUDGET_SECONDS, time.monotonic)
        self.assertIsNone(path)
        self.assertEqual(attempts, [{"server": self.ids["B"], "result": "central_unreachable"}])

    def test_a_stranger_gets_no_answer(self):
        self.server("B", True)
        peer = {"address": "127.0.0.1", "port": self.ports["B"]}
        self.assertIsNone(relay.ask(peer, "22" * 32, {**self.packet(), "budget": 5}, 5))

    def test_off_means_no_port(self):
        module = self.server("B", True)
        module.context.central.relay = {"enabled": False}
        module.run()
        self.assertIsNone(module.listener)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.ports["B"]), timeout=1)

    def test_report_after_three_failures_and_log_on_return(self):
        first = self.server("A", False, "B")
        second = self.server("B", True)
        central = first.context.central
        central.failures = 2
        first.watch_central()
        self.assertIsNone(first.outage)
        central.failures = 3
        with self.assertLogs("sg_agent.relay", "WARNING"):
            first.watch_central()
        first.watch_central()  # not again at once
        self.assertEqual(len(second.context.central.received), 1)
        central.failures = 0
        first.watch_central()
        ((category, events),) = [call.args for call in first.context.events.add.call_args_list]
        self.assertEqual((category, events[0][0]), ("connection", "central_outage_log"))
        self.assertEqual(events[0][1]["attempts"][0]["path"], [self.ids["B"]])
        self.assertIsNone(first.outage)

    def test_nobody_answers_so_it_waits_a_minute(self):
        first = self.server("A", False, "B")
        self.server("B", False)
        first.context.central.failures = 3
        with self.assertLogs("sg_agent.relay", "WARNING"):
            first.watch_central()
        first.watch_central()
        self.assertEqual(len(first.outage["attempts"]), 1)

    def test_neighbours_are_kept_on_disk(self):
        first = self.server("A", False, "B")
        again = self.make(FakeCentralLink(False))
        self.assertEqual(again.config, first.config)

    @unittest.skipUnless(relay_api, "fastapi and psycopg are not installed")
    def test_central_signs_like_the_agent(self):
        value = {"b": [1, None, "ы"], "a": {"c": 1.5}}
        self.assertEqual(relay_api.sign(MESH, value), relay.sign(MESH, value))
        self.assertEqual(relay_api.MAX_HOPS, relay.MAX_HOPS)


if __name__ == "__main__":
    unittest.main()
