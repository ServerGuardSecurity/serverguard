"""Tests of the agent module security.ports. Linux only, no root needed."""

import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error

if sys.platform != "linux":
    raise unittest.SkipTest("the agent runs on Linux only (/proc)")
from pathlib import Path
from unittest import mock

from sg_agent.modules.security import ports
from sg_agent.modules.security.ports import Process, Socket

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def listening(port, address="0.0.0.0", inode=1, protocol="tcp"):
    return Socket(protocol, address, port, "0.0.0.0", 0, ports.LISTEN if protocol == "tcp" else "07", 0, inode)


def connection(port, remote, state=ports.ESTABLISHED, address="10.0.0.5", inode=0):
    return Socket("tcp", address, port, remote, 50000, state, 0, inode)


def program(path, pid=100, **values):
    return Process(pid, os.path.basename(path), path, **values)


class PortsTest(unittest.TestCase):
    def setUp(self):
        self.programs, self.shells = {}, {}
        for target, value in (
            ("find_owners", lambda wanted: ({i: [i] for i in wanted if i in self.programs}, self.shells)),
            ("choose_process", lambda pids: self.programs[pids[0]] if pids else None),
            ("ephemeral_ports", lambda: range(32768, 61000)),
        ):
            patch = mock.patch.object(ports, target, value)
            patch.start()
            self.addCleanup(patch.stop)
        root = mock.patch.object(ports.os, "geteuid", return_value=0)
        root.start()
        self.addCleanup(root.stop)
        self.state = None
        self.context = mock.Mock()
        self.module = ports.Ports("security.ports", self.context)
        self.module.load_state = lambda: self.state
        self.module.save_state = lambda state: setattr(self, "state", state)
        self.module.interval = lambda: 15

    def analyze(self, *sockets):
        found, totals, shells, floods = ports.analyze(list(sockets))
        return list(found.values()), totals, shells, floods

    def risks(self, port, path, address="0.0.0.0", protocol="tcp", **values):
        self.programs[1] = program(path, **values) if path else None
        if not path:
            del self.programs[1]
        return self.analyze(listening(port, address, protocol=protocol))[0][0]["risks"]

    def run_module(self, *sockets):
        self.context.reset_mock()
        with mock.patch.object(ports, "read_sockets", lambda: list(sockets)):
            self.module.run()
        return self.context.events.add.call_args.args[1]

    def names(self, *sockets):
        return [name for name, _ in self.run_module(*sockets)]

    def test_kernel_table(self):
        text = HEADER + (
            "   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 4242 1 0\n"
            "   1: 0500000A:0016 01020304:C350 01 00000000:00000000 00:00000000 00000000     0        0 77 1 0\n"
        )
        first, second = ports.parse_sockets(text, "tcp")
        self.assertEqual(
            (first.address, first.port, first.state, first.uid, first.inode), ("127.0.0.1", 5432, "0A", 999, 4242)
        )
        self.assertEqual((second.remote, second.remote_port), ("4.3.2.1", 50000))
        self.assertEqual(ports.decode_address("0" * 32), "::")
        self.assertEqual(ports.decode_address("0000000000000000FFFF00000100007F"), "127.0.0.1")

    def test_known_and_unknown_programs(self):
        self.programs = {1: program("/usr/sbin/sshd"), 2: program("/srv/app/thing"), 3: program("/home/eve/nginx")}
        found, *_ = self.analyze(listening(2222, inode=1), listening(9999, inode=2), listening(18999, inode=3))
        self.assertEqual(
            [(r["service"], r["purpose"], r["purpose_source"]) for r in found],
            [("OpenSSH", "remote_access", "program"), (None, None, None), (None, None, None)],
        )

    def test_version_in_the_name_and_container_port(self):
        self.programs = {1: program("/usr/sbin/php-fpm8.3"), 2: program("/usr/bin/docker-proxy")}
        found, *_ = self.analyze(listening(9000, inode=1), listening(5432, inode=2))
        self.assertEqual([r["service"] for r in found], ["PostgreSQL", "PHP-FPM"])
        self.assertIn("exposed_service", found[0]["risks"])

    def test_both_families_are_one_port_but_another_program_is_not_hidden(self):
        self.programs = {1: program("/usr/sbin/nginx"), 2: program("/usr/sbin/nginx"), 3: program("/tmp/x")}
        found, totals, *_ = self.analyze(listening(80, inode=1), listening(80, "::", 2))
        self.assertEqual([r["addresses"] for r in found], [["0.0.0.0", "::"]])
        self.assertEqual(totals["tcp"], 1)
        found, *_ = self.analyze(listening(80, inode=1), listening(80, "::", 3))
        self.assertEqual([r["path"] for r in found], ["/usr/sbin/nginx", "/tmp/x"])

    def test_exposure(self):
        for address, expected in (
            ("0.0.0.0", "all"),
            ("127.0.0.53", "local"),
            ("192.168.1.5", "network"),
            ("8.8.8.8", "internet"),
        ):
            self.assertEqual(ports.exposure_of(address), expected)

    def test_risks(self):
        for expected, arguments, values in (
            ([], (22, "/usr/sbin/sshd"), {}),
            ([], (5432, "/usr/lib/postgresql/16/bin/postgres", "127.0.0.1"), {}),
            (["exposed_service"], (5432, "/usr/lib/postgresql/16/bin/postgres"), {}),
            (["exposed_service"], (2375, "/usr/bin/dockerd"), {}),
            (["unencrypted"], (23, "/usr/sbin/in.telnetd"), {}),
            (["writable_directory", "hidden_file"], (8000, "/tmp/.x"), {}),
            (["memory_only"], (8000, "/memfd:x"), {"deleted": True}),
            (["program_deleted"], (8000, "/opt/x"), {"deleted": True}),
            (["program_updated"], (443, "/usr/sbin/nginx"), {"deleted": True, "replaced": True}),
            (["shell"], (8000, "/usr/bin/bash"), {}),
            (["backdoor_port"], (31337, "/opt/x"), {}),
            (["unknown_owner"], (8000, None), {}),
            ([], (51820, None, "0.0.0.0", "udp"), {}),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.risks(*arguments, **values), expected)

    def test_connections_and_floods(self):
        self.programs = {1: program("/usr/sbin/nginx")}
        sockets = [listening(443), *[connection(443, "8.8.8.8")] * ports.CLIENT_FLOOD, connection(443, "10.0.0.9")]
        sockets += [connection(40000, "1.1.1.1")] + [connection(443, "9.9.9.9", ports.SYN_RECV)] * ports.SYN_FLOOD
        found, totals, _, floods = self.analyze(*sockets)
        self.assertEqual((found[0]["connections"], found[0]["clients"]), (ports.CLIENT_FLOOD + 1, 2))
        self.assertEqual(
            (totals["incoming"], totals["outgoing"], totals["half_open"]), (ports.CLIENT_FLOOD + 1, 1, 200)
        )
        self.assertEqual([f["kind"] for f in floods], ["client", "syn"])
        self.assertEqual(self.names(*sockets), ["connection_flood"] * 2)
        self.assertEqual(self.names(*sockets), [])  # one flood is one event

    def test_changes(self):
        self.programs = {1: program("/usr/sbin/sshd"), 2: program("/opt/app")}
        ssh, new = listening(22, inode=1), listening(8080, inode=2)
        self.assertEqual(self.names(ssh), [])  # what was there before is not news
        self.assertEqual(self.names(ssh, new), [])
        self.assertEqual(self.names(ssh), [])  # it did not stay
        self.assertEqual(self.names(ssh, new), [])
        self.assertEqual(self.names(ssh, new), ["port_opened"])
        self.assertEqual(self.names(ssh, new), [])
        self.assertEqual(self.names(new), [])
        self.assertEqual(self.names(ssh, new), [])  # a restart is not news
        self.assertEqual(self.names(new), [])
        self.assertEqual(self.names(new), ["port_closed"])
        self.programs[2] = program("/opt/other")
        [(name, details)] = self.run_module(new)
        self.assertEqual(
            (name, details["path"], details["previous_path"]), ("port_owner_changed", "/opt/other", "/opt/app")
        )

    def test_danger_is_reported_at_once_and_only_once(self):
        self.programs = {1: program("/tmp/x")}
        self.assertEqual(self.names(listening(8080)), ["port_suspicious"])
        self.assertEqual(self.names(listening(8080)), [])
        self.programs = {1: program("/tmp/x"), 2: program("/dev/shm/y")}
        self.assertEqual(self.names(listening(8080), listening(8081, inode=2)), ["port_opened", "port_suspicious"])

    def test_temporary_udp_ports_make_no_events(self):
        self.assertEqual(self.names(), [])
        for _ in range(3):
            self.assertEqual(self.names(listening(40001, protocol="udp")), [])
        for _ in range(3):
            self.assertEqual(self.names(), [])

    def test_many_changes_are_one_event(self):
        self.names()
        many = [listening(port, inode=0) for port in range(2000, 2100)]
        self.names(*many)
        [(name, details)] = self.run_module(*many)
        self.assertEqual((name, details["count"], details["ports"][0]), ("port_opened", 100, "tcp/2000"))

    def test_reverse_shell(self):
        self.shells = {500: 9, 501: 10}
        with mock.patch.object(ports, "read_process", lambda pid: program("/usr/bin/bash", pid)):
            sockets = [connection(40000, "8.8.8.8", inode=9), connection(40001, "127.0.0.1", inode=10)]
            [(name, details)] = self.run_module(*sockets)
            self.assertEqual((name, details["source_ip"], details["pid"]), ("reverse_shell", "8.8.8.8", 500))
            self.assertEqual(self.names(*sockets), [])

    def test_snapshot_is_limited_and_dangers_stay_in_it(self):
        self.programs = {1: program("/tmp/x")}
        many = [listening(port, inode=0) for port in range(1, 1000)]
        self.run_module(*many, listening(60000))
        path, payload = self.context.central.call.call_args.args
        self.assertEqual(
            (path, payload["count"], len(payload["ports"])), ("/api/v1/agents/ports", 1000, ports.MAX_PORTS)
        )
        self.assertEqual(payload["ports"][0]["port"], 60000)

    def test_old_central_is_explained(self):
        self.context.central.call.side_effect = urllib.error.HTTPError("", 404, "", {}, None)
        with self.assertRaisesRegex(RuntimeError, "Central is too old"):
            self.run_module()

    def test_names_cannot_carry_control_characters(self):
        self.assertEqual(ports.clean("a\nb\x1b\udcff\u202ec" + "d" * 99, 8), "a?b???cd")


class RealSystemTest(unittest.TestCase):
    def test_finds_itself(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port)):
                found, *_ = ports.analyze(ports.read_sockets())
        [record] = [r for r in found.values() if r["port"] == port and r["protocol"] == "tcp"]
        self.assertEqual((record["pid"], record["exposure"], record["connections"]), (os.getpid(), "local", 1))
        self.assertEqual(record["path"], os.path.realpath(sys.executable))

    def test_service_and_replaced_program(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(ports, "PROC", Path(directory)):
            process = Path(directory) / "7"
            (process / "root/usr/sbin").mkdir(parents=True)
            (process / "comm").write_text("nginx\n")
            (process / "cgroup").write_text("0::/system.slice/nginx.service\n")
            (process / "exe").symlink_to("/usr/sbin/nginx (deleted)")
            found = ports.read_process(7)
            self.assertEqual((found.name, found.path, found.unit), ("nginx", "/usr/sbin/nginx", "nginx.service"))
            self.assertEqual((found.deleted, found.replaced), (True, False))
            (process / "root/usr/sbin/nginx").touch()
            self.assertTrue(ports.read_process(7).replaced)
            self.assertEqual(ports.read_process(8).path, None)

    def test_shell_on_a_socket_is_seen(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            client = socket.create_connection(server.getsockname())
            shell = subprocess.Popen(["/bin/sh", "-c", "read x; exit"], stdin=client, stdout=client)
            inode = os.fstat(client.fileno()).st_ino
            try:
                for _ in range(100):
                    _, shells = ports.find_owners(set())
                    if shell.pid in shells:
                        break
                self.assertEqual(shells.get(shell.pid), inode)
            finally:
                shell.kill()
                shell.wait()
                client.close()


if __name__ == "__main__":
    unittest.main()
