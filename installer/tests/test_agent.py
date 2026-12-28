"""Agent tests. Linux only, no root needed:

cd installer && python3 -m unittest discover -s tests -t .
"""

import base64
import contextlib
import io
import json
import tempfile
import sys
import threading
import unittest

if sys.platform != "linux":
    raise unittest.SkipTest("the agent runs on Linux only (pwd, ping, journald)")
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from sg_agent.core import cli, storage
from sg_agent.core.central import Central
from sg_agent.core.runner import Runner
from sg_agent.modules import connections
from sg_agent.modules.security import ports, ssh_keys, ssh_logins, users
from tests import tls


class FakeCentral(BaseHTTPRequestHandler):
    """Applies the same token length rule as infrastructure_api.py."""

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        path = self.path.rsplit("/", 1)[-1]
        self.server.requests.append((path, body))
        status = 200
        if path in self.server.failing:
            status = 404
        elif path in ("enroll", "heartbeat") and len(body["token"]) < 20:
            status = 422
        answer = {"success": True, "agent_token": self.server.token}
        if path == "heartbeat" and self.server.certificate:
            answer["certificate"] = self.server.certificate
        if path == "heartbeat" and self.server.watch is not None:
            answer["watch"] = self.server.watch
        if path == "heartbeat" and self.server.configuration:
            answer["configuration"] = self.server.configuration.pop()
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())

    def log_message(self, *arguments):
        pass


def entry(message, cursor="c1", at=1_000_000):
    return {"MESSAGE": message, "__CURSOR": cursor, "__REALTIME_TIMESTAMP": str(at)}


def user(name, uid=1000, home="/nonexistent"):
    return {"username": name, "uid": uid, "gid": uid, "home": home, "shell": "/bin/bash"}


class AgentTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.server = HTTPServer(("127.0.0.1", 0), FakeCentral)
        self.server.requests, self.server.failing = [], set()
        self.server.configuration = []
        self.server.watch = None
        self.server.token = "t" * 48
        self.server.certificate = None
        self.pin = tls.secure(self.server, self.root / "tls")
        self.url = f"https://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        self.accounts = {"root": user("root", 0)}
        self.journal = []
        self.positions = []
        for target, name, value in (
            (storage, "CONFIG_DIRECTORY", self.root / "etc"),
            (storage, "STATE_DIRECTORY", self.root / "var"),
            (users, "collect", lambda: dict(self.accounts)),
            (ssh_logins, "read_journal", self.read_journal),
            (ports, "read_sockets", list),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        storage.write_json(
            storage.config_path(),
            {"central_api_url": self.url, "certificate_sha256": self.pin, "agent_token": "t" * 48},
        )
        self.log = io.StringIO()
        redirect = contextlib.redirect_stderr(self.log)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def read_journal(self, position):
        self.positions.append(position)
        entries, self.journal = self.journal, []
        return entries

    def runner(self):
        return Runner(Central())

    def tick(self, runner):
        runner.due.clear()  # everything is due
        self.server.requests.clear()
        runner.tick()
        return [path for path, _ in self.server.requests]

    def sent_events(self):
        return [
            event["event_type"]
            for path, body in self.server.requests
            if path == "security-events"
            for event in body["events"]
        ]

    def switch(self, command, name):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main([command, name]), 0)
        return output.getvalue()

    def test_discovers_modules_and_options(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            cli.main(["modules"])
        self.assertEqual(
            [line.split()[0] for line in output.getvalue().splitlines()],
            [
                "agent_relay",
                "connections",
                "relay",
                "security",
                "security.ports",
                "security.ssh_keys",
                "security.ssh_logins",
                "security.ssh_logins.failed",
                "security.ssh_logins.successful",
                "security.users",
                "telemetry",
            ],
        )

    def test_enrollment_saves_agent_token(self):
        storage.write_json(
            storage.config_path(),
            {"central_api_url": self.url, "certificate_sha256": self.pin, "enrollment_token": "e" * 43},
        )
        Central().enroll_if_needed()
        saved = storage.read_json(storage.config_path())
        self.assertEqual(saved["agent_token"], "t" * 48)
        self.assertNotIn("enrollment_token", saved)

    def test_heartbeat_is_accepted_and_survives_disabled_telemetry(self):
        runner = self.runner()
        self.assertEqual(self.tick(runner), ["ports", "telemetry", "heartbeat"])
        self.switch("disable", "telemetry")
        self.assertEqual(self.tick(runner), ["ports", "heartbeat"])
        self.assertNotIn("failed", self.log.getvalue())

    def test_user_events_and_new_baseline_after_enable(self):
        runner = self.runner()
        self.tick(runner)
        self.assertEqual(self.sent_events(), [])
        self.accounts["eve"] = user("eve")
        self.tick(runner)
        self.assertEqual(self.sent_events(), ["user_created"])

        self.switch("disable", "security.users")
        self.accounts["mallory"] = user("mallory")
        self.tick(runner)
        self.assertEqual(self.sent_events(), [])
        self.switch("enable", "security.users")
        self.tick(runner)
        self.assertEqual(self.sent_events(), [])
        del self.accounts["eve"]
        self.tick(runner)
        self.assertEqual(self.sent_events(), ["user_deleted"])

    def test_login_options_are_independent(self):
        runner = self.runner()
        self.tick(runner)
        both = [
            entry("Accepted password for root from 10.0.0.1 port 5 ssh2", "a"),
            entry("Failed password for root from 10.0.0.2 port 6 ssh2", "b", 2_000_000),
        ]
        for disabled, expected in (
            (None, ["ssh_login_success", "ssh_login_failed"]),
            ("security.ssh_logins.successful", ["ssh_login_failed"]),
            ("security.ssh_logins.failed", ["ssh_login_success"]),
        ):
            with self.subTest(disabled=disabled):
                if disabled:
                    self.switch("disable", disabled)
                self.journal = list(both)
                self.tick(runner)
                self.assertEqual(self.sent_events(), expected)
                if disabled:
                    self.switch("enable", disabled)
        self.assertEqual(self.positions[-1], ["--after-cursor=b"])

    def test_security_group_stops_everything_inside(self):
        runner = self.runner()
        self.tick(runner)
        output = self.switch("disable", "security")
        self.assertIn("off (parent is off)", output)
        self.accounts["eve"] = user("eve")
        self.journal = [entry("Accepted password for root from 10.0.0.1 port 5 ssh2")]
        self.assertEqual(self.tick(runner), ["telemetry", "heartbeat"])
        self.assertTrue(self.journal)

    def test_one_failing_module_does_not_stop_others(self):
        runner = self.runner()
        with mock.patch.object(users, "collect", side_effect=OSError("boom")):
            self.assertEqual(self.tick(runner), ["ports", "telemetry", "heartbeat"])
            self.tick(runner)
        self.assertEqual(self.log.getvalue().count("boom"), 1)

    def test_events_stay_queued_until_central_accepts(self):
        runner = self.runner()
        self.tick(runner)
        self.server.failing.add("security-events")
        self.accounts["eve"] = user("eve")
        self.tick(runner)
        self.server.failing.clear()
        restarted = self.runner()
        self.tick(restarted)
        self.assertEqual(self.sent_events(), ["user_created"])
        self.assertEqual(restarted.events.pending, [])

    def test_applies_and_confirms_changes_from_central(self):
        runner = self.runner()
        self.server.configuration = [
            {
                "version": 7,
                "security_scan_interval": 1,
                "interval_seconds": 60,
                "modules": {"security.users": False, "no.such": False, "telemetry": "x"},
            }
        ]
        self.tick(runner)
        first, confirmation = [body["state"] for path, body in self.server.requests if path == "heartbeat"]
        self.assertEqual((first["configuration_version"], confirmation["configuration_version"]), (0, 7))
        self.assertEqual([m["name"] for m in confirmation["modules"] if not m["enabled"]], ["security.users"])
        self.assertEqual((confirmation["interval_seconds"], confirmation["security_scan_interval"]), (60, 5))
        restarted = self.runner()
        self.assertEqual(restarted.state(), {**confirmation})
        self.assertEqual(storage.read_json(storage.switches_path()), {"security.users": False})

    def test_controller_reports_only_changes(self):
        answers = {"10.0.0.1": True, "10.0.0.2": False}
        reports = []

        def check(runner):
            self.tick(runner)
            reports.append(
                [
                    {r["id"]: r["ok"] for r in body["results"]}
                    for path, body in self.server.requests
                    if path == "connections"
                ]
            )

        with mock.patch.object(connections, "ping", lambda addresses: [answers[a] for a in addresses]):
            runner = self.runner()
            check(runner)  # nothing assigned
            self.server.watch = {
                "interval": 30,
                "targets": [{"id": "a", "address": "10.0.0.1"}, {"id": "b", "address": "10.0.0.2"}],
            }
            for _ in range(4):  # the list arrives; first failure; second failure; no change
                check(runner)
            answers["10.0.0.1"] = False
            check(runner)  # one lost packet
            answers["10.0.0.1"] = True
            check(runner)
            answers["10.0.0.2"] = True
            self.server.failing.add("connections")
            check(runner)
            self.server.failing.clear()
            check(runner)  # sent again
            self.server.watch = {"interval": 30, "targets": [{"id": "b", "address": "10.0.0.2"}]}
            check(runner)
            check(runner)
        self.assertEqual(
            reports,
            [
                [],
                [],
                [{"a": True}],
                [{"a": True, "b": False}],
                [],
                [],
                [],
                [{"a": True, "b": True}],
                [{"a": True, "b": True}],
                [],
                [{"b": True}],
            ],
        )

    def test_only_plain_addresses_are_pinged(self):
        self.server.watch = {"interval": 30, "targets": [{"id": "a", "address": "-f 10.0.0.1"}]}
        with mock.patch.object(connections, "ping") as ping:
            runner = self.runner()
            self.tick(runner)
            self.tick(runner)
        self.assertEqual([call.args for call in ping.call_args_list], [([],)])

    def test_real_ping(self):
        self.assertEqual(connections.ping([]), [])
        self.assertEqual(connections.ping(["127.0.0.1", "192.0.2.1"]), [True, False])

    def test_restart_is_confirmed_before_exit(self):
        runner = self.runner()
        self.server.configuration = [{"version": 2, "restart": True}]
        with self.assertRaises(SystemExit):
            self.tick(runner)
        self.assertEqual(self.server.requests[-1][1]["state"]["configuration_version"], 2)

    def test_module_error_is_reported(self):
        runner = self.runner()
        with mock.patch.object(users, "collect", side_effect=OSError("boom")):
            self.tick(runner)
        errors = {m["name"]: m["error"] for m in runner.state()["modules"] if m["error"]}
        self.assertEqual(errors, {"security.users": "OSError: boom"})

    def test_damaged_switch_file_keeps_previous_values(self):
        self.switch("disable", "security")
        runner = self.runner()
        storage.switches_path().write_text("{broken")
        self.tick(runner)
        self.assertFalse(runner.switches.is_enabled("security.users"))

    def test_unknown_module_is_rejected(self):
        self.assertEqual(cli.main(["disable", "security.typo"]), 2)
        self.assertFalse(storage.switches_path().exists())

    def test_old_state_is_migrated(self):
        storage.write_json(
            storage.state_path("security-state"),
            {"users": {}, "ssh_keys": {}, "pending_events": [{"event_type": "old"}]},
        )
        self.tick(self.runner())
        self.assertEqual(self.sent_events(), ["old", "user_created"])
        self.assertFalse(storage.state_path("security-state").exists())


class SshKeysTest(unittest.TestCase):
    def test_options_comments_and_bad_bytes(self):
        key = base64.b64encode(b"key").decode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "authorized_keys"
            path.write_bytes(
                b'# comment\n\xff\xfe\nfrom="10.0.0.1" ssh-ed25519 ' + key.encode() + b" me\nssh-rsa not-base64!\n"
            )
            keys = ssh_keys.parse(path, "root")
        self.assertEqual([(k["key_type"], k["line"]) for k in keys.values()], [("ssh-ed25519", 3)])
        self.assertEqual([e[0] for e in ssh_keys.compare({}, keys)], ["ssh_key_added"])
        self.assertEqual([e[0] for e in ssh_keys.compare(keys, {})], ["ssh_key_removed"])


class SshLoginsTest(unittest.TestCase):
    def test_failures_are_grouped_by_address(self):
        _, failed = ssh_logins.parse(
            [
                entry("Failed password for root from 10.0.0.2 port 6 ssh2"),
                entry("Failed password for invalid user admin from 10.0.0.2 port 7 ssh2"),
                entry("Connection closed by invalid user admin 10.0.0.2 port 7 [preauth]"),
                entry("Connection closed by authenticating user root 10.0.0.3 port 9 [preauth]"),
                entry("Server listening on 0.0.0.0 port 22."),
            ]
        )
        self.assertEqual(
            [(f["source_ip"], f["attempts"], f["usernames"]) for f in failed],
            [("10.0.0.2", 2, ["root", "admin"]), ("10.0.0.3", 1, ["root"])],
        )

    def test_username_cannot_spoof_the_address(self):
        spoof = "x from 1.1.1.1 port 1 ssh2"
        successful, failed = ssh_logins.parse(
            [entry(f"Failed password for invalid user {spoof} from 10.0.0.2 port 6 ssh2")]
        )
        self.assertEqual(successful, [])
        self.assertEqual(failed[0]["source_ip"], "10.0.0.2")

    def test_key_login_and_byte_message(self):
        text = "Accepted publickey for root from fe80::1 port 5 ssh2: ED25519 SHA256:abc"
        successful, _ = ssh_logins.parse([entry(list(text.encode()))])
        self.assertEqual(successful[0]["source_ip"], "fe80::1")
        self.assertEqual(successful[0]["key"], "ED25519 SHA256:abc")


if __name__ == "__main__":
    unittest.main()
