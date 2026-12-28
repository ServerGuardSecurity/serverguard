"""The event queue of the agent on SQLite (sg_agent/core/outbox.py). No network, no root."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from sg_agent.core import cli, outbox, storage
from sg_agent.core.events import EventQueue, make_event
from sg_agent.core.outbox import is_routine

INSTALLER = Path(__file__).resolve().parent.parent
REPOSITORY = INSTALLER.parent


def routine(number: int) -> tuple[str, dict]:
    return "ssh_login_success", {"username": f"u{number}"}


def important(number: int) -> tuple[str, dict]:
    return "user_created", {"username": f"u{number}"}


class OutboxTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        patch = mock.patch.object(storage, "STATE_DIRECTORY", self.root / "var")
        patch.start()
        self.addCleanup(patch.stop)

    def queue(self) -> EventQueue:
        queue = EventQueue()
        self.addCleanup(queue.outbox.close)
        return queue

    @staticmethod
    def central(fail: bool = False) -> mock.Mock:
        central = mock.Mock()
        central.call.side_effect = urllib.error.URLError("no route") if fail else (lambda path, payload: {})
        return central

    @staticmethod
    def sent(central: mock.Mock) -> list[dict]:
        return [event for call in central.call.call_args_list for event in call.args[1]["events"]]

    # ------------------------------------------------------------- basics

    def test_events_survive_a_restart_and_leave_only_when_confirmed(self):
        queue = self.queue()
        queue.add("user_management", [important(i) for i in range(3)])
        with self.assertRaises(urllib.error.URLError):
            queue.send(self.central(fail=True))
        restarted = self.queue()
        self.assertEqual([e["details"]["username"] for e in restarted.pending], ["u0", "u1", "u2"])

        central = self.central()
        restarted.send(central)
        self.assertEqual(restarted.pending, [])
        self.assertEqual(central.call.call_args.args[0], "/api/v1/agents/security-events")

    def test_request_has_the_same_format_as_before(self):
        queue = self.queue()
        queue.add("user_management", [important(1)])
        central = self.central()
        queue.send(central)
        payload = central.call.call_args.args[1]
        self.assertEqual(set(payload), {"agent_version", "hostname", "events"})
        (event,) = payload["events"]
        self.assertEqual(
            set(event),
            {"event_id", "event_type", "category", "hostname", "agent_version", "detected_at", "details", "seq"},
        )
        self.assertEqual(event["seq"], 1)
        self.assertEqual((event["event_type"], event["category"]), ("user_created", "user_management"))

    def test_service_events_of_the_relay_never_go_the_direct_way(self):
        queue = self.queue()
        queue.outbox.add_service(make_event("agent", "relay_status", {"distance": 1}))
        queue.add("user_management", [important(1)])
        central = self.central()
        queue.send(central)
        self.assertEqual([e["event_type"] for e in self.sent(central)], ["user_created"])
        self.assertEqual([e["event_type"] for e in queue.pending], ["relay_status"])

    def test_direct_way_can_be_forbidden(self):
        queue = self.queue()
        queue.add("user_management", [important(1)])
        queue.direct_allowed = False
        central = self.central()
        queue.send(central)
        central.call.assert_not_called()

    def test_transit_is_limited_per_source_and_held_once(self):
        queue = self.queue()
        outbox_ = queue.outbox
        with mock.patch.object(outbox, "TRANSIT_EVENTS", 8):
            results = [outbox_.accept_transit(f"e{i}", "noisy", {"n": i}, "b") for i in range(3)]
            self.assertEqual(results, ["stored", "stored", "busy"])  # 25 % of 8
            self.assertEqual(outbox_.accept_transit("e0", "noisy", {"n": 0}, "b"), "duplicate")
            self.assertEqual(outbox_.accept_transit("x", "quiet", {"n": 9}, "d"), "stored")
        self.assertEqual(outbox_.came_from(["e1", "x"]), {"b", "d"})
        newer = {"header": {"sealed_at": 5}}
        self.assertEqual(outbox_.accept_transit("x", "quiet", newer, "b"), "stored")  # sealed again: replaces
        self.assertEqual(outbox_.transit_take(10)[-1], newer)
        outbox_.transit_done(["e0"])  # passed on; its source sends it again later: taken again
        self.assertEqual(outbox_.accept_transit("e0", "noisy", {"n": 0}, "b"), "stored")
        self.assertEqual(outbox_.came_from(["e0"]), {"b"})

    def test_events_handed_over_wait_for_the_receipt(self):
        queue = self.queue()
        queue.add("user_management", [important(1)])
        (event,) = queue.pending
        queue.outbox.hand_over([event["event_id"]], "b", until=0)
        self.assertEqual(queue.outbox.take(10, make_event), [])
        self.assertEqual(queue.outbox.back_to_pending(), 1)  # no receipt in time: out again
        self.assertEqual(len(queue.outbox.take(10, make_event)), 1)

    def test_batches_of_one_hundred_in_order(self):
        queue = self.queue()
        queue.add("user_management", [important(i) for i in range(250)])
        central = self.central()
        for _ in range(3):
            queue.send(central)
        self.assertEqual([len(call.args[1]["events"]) for call in central.call.call_args_list], [100, 100, 50])
        self.assertEqual([e["details"]["username"] for e in self.sent(central)], [f"u{i}" for i in range(250)])
        queue.send(central)  # nothing left: no request
        self.assertEqual(central.call.call_count, 3)

    def test_crash_after_add_keeps_the_events(self):
        # A separate process that ends without closing anything, as kill -9 would.
        script = (
            "import os, sys; from pathlib import Path; from sg_agent.core import storage;"
            f"storage.STATE_DIRECTORY = Path({str(storage.STATE_DIRECTORY)!r});"
            "from sg_agent.core.events import EventQueue;"
            "EventQueue().add('user_management', [('user_created', {'username': 'eve'})]); os._exit(9)"
        )
        result = subprocess.run(
            [sys.executable, "-c", script], cwd=INSTALLER, capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 9, result.stderr)
        self.assertEqual([e["details"] for e in self.queue().pending], [{"username": "eve"}])

    def test_sequence_numbers_grow_and_are_never_reused(self):
        queue = self.queue()
        queue.add("user_management", [important(i) for i in range(3)])
        queue.send(self.central())
        self.assertEqual(queue.outbox.summary()["events"], 0)
        queue.add("user_management", [important(9)])
        self.assertEqual(queue.outbox.summary()["last_seq"], 4)
        self.assertEqual(self.queue().outbox.summary()["last_seq"], 4)

    def test_files_are_private(self):
        self.queue().add("user_management", [important(1)])
        self.assertEqual(stat.S_IMODE(storage.STATE_DIRECTORY.stat().st_mode), 0o700)
        for name in ("outbox.sqlite3", "outbox.sqlite3-wal"):
            path = storage.STATE_DIRECTORY / name
            if path.exists():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0, name)

    def test_threads_may_add_at_the_same_time(self):
        queue = self.queue()

        def work(start):
            for i in range(start, start + 50):
                queue.add("user_management", [important(i)])

        threads = [threading.Thread(target=work, args=(n * 50,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len({e["event_id"] for e in queue.pending}), 200)

    # ----------------------------------------------------------- migration

    def write_old_queue(self, value) -> Path:
        old = storage.state_path("events")
        storage.write_json(old, value)
        return old

    def test_takes_over_the_old_json_queue(self):
        old_events = [make_event("user_management", *important(i)) for i in range(3)]
        old = self.write_old_queue(old_events)
        queue = self.queue()
        self.assertEqual(queue.pending, old_events)
        self.assertFalse(old.exists())
        self.assertTrue(old.with_name("events.json.migrated").exists())

    def test_old_events_without_an_identifier_are_not_lost(self):
        self.write_old_queue([{"event_type": "user_created", "details": {}}, "garbage"])
        (event,) = self.queue().pending
        self.assertEqual(event["event_type"], "user_created")
        self.assertRegex(event["event_id"], r"^[0-9a-f-]{36}$")

    def test_migration_repeated_after_a_crash_adds_nothing_twice(self):
        old_events = [make_event("user_management", *important(i)) for i in range(3)]
        self.write_old_queue(old_events)
        self.queue()
        self.write_old_queue(old_events)  # as if the rename had not happened
        self.assertEqual(len(self.queue().pending), 3)

    def test_damaged_old_queue_is_kept_aside(self):
        old = storage.state_path("events")
        old.parent.mkdir(parents=True)
        old.write_text('{"not": "a list"}')
        with self.assertLogs("sg_agent.outbox", "ERROR"):
            self.assertEqual(self.queue().pending, [])
        self.assertTrue(old.with_name("events.json.damaged").exists())

    def test_damaged_database_is_kept_aside_and_a_new_one_works(self):
        outbox.path().parent.mkdir(parents=True)
        outbox.path().write_bytes(b"this is not SQLite" * 100)
        with self.assertLogs("sg_agent.outbox", "ERROR"):
            queue = self.queue()
        queue.add("user_management", [important(1)])
        self.assertEqual(len(queue.pending), 1)
        self.assertTrue(list(outbox.path().parent.glob("outbox.sqlite3.damaged-*")))

    # ------------------------------------------------------------ overflow

    def limits(self, events: int, soft_bytes: int = 10**9, hard_bytes: int = 10**9):
        for name, value in (("SOFT_EVENTS", events), ("SOFT_BYTES", soft_bytes), ("HARD_BYTES", hard_bytes)):
            patch = mock.patch.object(outbox, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_routine_events_make_room_oldest_first(self):
        self.limits(events=4)
        queue = self.queue()
        queue.add("ssh_access", [routine(i) for i in range(4)])
        with self.assertLogs("sg_agent.outbox", "ERROR"):
            queue.add("ssh_access", [routine(4), routine(5)])
        names = [e["details"]["username"] for e in queue.pending if e["event_type"] == "ssh_login_success"]
        self.assertEqual(names, ["u2", "u3", "u4", "u5"])

    def test_important_events_are_never_pushed_out(self):
        self.limits(events=3)
        queue = self.queue()
        queue.add("user_management", [important(i) for i in range(3)])
        with self.assertLogs("sg_agent.outbox", "ERROR"):
            queue.add("ssh_access", [routine(0)])  # no room and nothing routine to drop
        queue.add("user_management", [important(3), important(4)])  # beyond the soft limit
        kinds = [e["event_type"] for e in queue.pending]
        self.assertEqual(kinds.count("user_created"), 5)
        self.assertNotIn("ssh_login_success", kinds)

    def test_important_event_beyond_the_hard_limit_is_counted_not_lost_silently(self):
        self.limits(events=10, soft_bytes=10**9, hard_bytes=600)
        queue = self.queue()
        queue.add("user_management", [important(0)])
        with self.assertLogs("sg_agent.outbox", "ERROR") as log:
            queue.add("user_management", [("user_created", {"username": "x" * 1000})])
        self.assertIn("1 × user_created", log.output[0])
        self.assertEqual(queue.outbox.summary()["lost_not_reported"], {"user_created": 1})

    def test_losses_reach_central_first_as_one_event(self):
        self.limits(events=2)
        queue = self.queue()
        queue.add("ssh_access", [routine(i) for i in range(2)])
        with self.assertLogs("sg_agent.outbox", "ERROR"):
            queue.add("ssh_access", [routine(i) for i in range(2, 7)])
        central = self.central()
        queue.send(central)
        first, *rest = self.sent(central)
        self.assertEqual(first["event_type"], "agent_queue_overflow")
        self.assertEqual(first["details"]["lost"], {"ssh_login_success": 5})
        self.assertEqual(first["details"]["total"], 5)
        self.assertEqual([e["details"]["username"] for e in rest], ["u5", "u6"])
        self.assertEqual(queue.outbox.summary()["lost_not_reported"], {})

    def test_one_overflow_report_waits_at_a_time(self):
        self.limits(events=1)
        queue = self.queue()
        queue.add("ssh_access", [routine(0)])
        broken = self.central(fail=True)
        for i in range(1, 4):
            with self.assertLogs("sg_agent.outbox", "ERROR"):
                queue.add("ssh_access", [routine(i)])
            with self.assertRaises(urllib.error.URLError):
                queue.send(broken)
        kinds = [e["event_type"] for e in queue.pending]
        self.assertEqual(kinds.count("agent_queue_overflow"), 1)  # the report itself is outside the limits
        self.assertEqual(queue.outbox.summary()["lost_not_reported"], {"ssh_login_success": 2})

        central = self.central()
        queue.send(central)
        queue.send(central)
        reports = [e for e in self.sent(central) if e["event_type"] == "agent_queue_overflow"]
        self.assertEqual([r["details"]["total"] for r in reports], [1, 2])

    # ---------------------------------------------- the same rules as Central

    def test_routine_events_are_those_central_keeps_only_for_a_while(self):
        schema = (INSTALLER / "modules/postgresql/schema.sql").read_text(encoding="utf-8")
        body = re.search(r"FUNCTION sg_event_is_routine.*?\$\$(.*?)\$\$", schema, re.S).group(1)
        self.assertIn("p_severity IN ('info', 'low')", body)
        central_types = set(re.findall(r"'([a-z_]+)'", body.split("p_type IN", 1)[1]))
        conditional = {"ssh_login_failed", "port_opened"}  # routine only while their severity is low
        self.assertEqual(central_types, outbox.ROUTINE_TYPES | conditional)

        api = (INSTALLER / "fastapi/infrastructure_api.py").read_text(encoding="utf-8")
        limit = int(re.search(r"^FAILED_LOGIN_WARNING_ATTEMPTS = (\d+)", api, re.M).group(1))
        self.assertEqual(limit, outbox.FAILED_LOGIN_WARNING_ATTEMPTS)
        self.assertIn('event.event_type == "port_opened" and details.get("exposure") == "local"', api)
        types = re.search(r"SECURITY_EVENT_TYPES[^=]*= \{(.*?)\n\}", api, re.S).group(1)
        for name in ("ssh_login_success", "port_closed"):
            self.assertRegex(types, rf'"{name}": \("(info|low)"')

    def test_which_events_are_routine(self):
        self.assertTrue(is_routine("ssh_login_success", {}))
        self.assertTrue(is_routine("ssh_login_failed", {"attempts": 9}))
        self.assertFalse(is_routine("ssh_login_failed", {"attempts": 10}))
        self.assertTrue(is_routine("port_opened", {"exposure": "local"}))
        self.assertFalse(is_routine("port_opened", {"exposure": "all"}))
        for name in ("user_created", "ssh_key_added", "reverse_shell", "central_outage_log", "something_new"):
            self.assertFalse(is_routine(name, {}), name)

    # ------------------------------------------------------- command line

    def test_queue_command(self):
        self.queue().add("user_management", [important(1)])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli.main(["queue", "--json"]), 0)
        summary = json.loads(output.getvalue())
        self.assertEqual((summary["events"], summary["important"]), (1, 1))

    def test_agent_lab_inspection_still_compiles(self):
        sys.path.insert(0, str(REPOSITORY / "serverguard-lab"))
        self.addCleanup(sys.path.remove, str(REPOSITORY / "serverguard-lab"))
        try:
            from sglab import agent
        except ImportError as error:
            self.skipTest(f"Agent Lab cannot be imported here: {error}")
        code = agent.INSPECT.replace("__PATHS__", json.dumps(agent.PATHS)).replace("__UNIT__", repr(agent.UNIT))
        compile(code, "inspect", "exec")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
