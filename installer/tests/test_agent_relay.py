"""Agent Relay v2 end to end: real agents (sg_agent.relay2) talking mutual TLS on
this machine, the real API of Central and PostgreSQL. Needs SERVERGUARD_TEST_DSN.

    Central <- a (reaches Central) <- b (database server, no internet) <- c (isolated, talks to b only)
                                   <- d (another neighbour of b, no way to Central)
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import tempfile
import time
import unittest
import urllib.error
import uuid
from pathlib import Path
from unittest import mock

from tests.central import CentralTest

try:
    from sg_agent.core import relay_crypto as rc
    from sg_agent.core.events import make_event
    from sg_agent.core.outbox import Outbox
    from sg_agent.relay2 import identity as identities
    from sg_agent.relay2 import node as nodes
    from sg_agent.relay2 import protocol
except ImportError:  # cryptography is not installed
    nodes = None

NAMES = ("a", "b", "c", "d")
TOKENS = {name: f"{name}-relay-agent-token" * 3 for name in NAMES}
STATE = {"configuration_version": 1, "modules": [], "interval_seconds": 5, "security_scan_interval": 15}


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class CentralLink:
    """The part of sg_agent.core.central.Central the relay uses, over the test client."""

    def __init__(self, test, token: str) -> None:
        self.test, self.token = test, token
        self.reachable = True
        self.failures, self.last_success, self.last_error = 0, None, None
        self.relay2 = None
        self.config = {"central_api_url": "https://127.0.0.1:1"}

    def call(self, path: str, payload: dict) -> dict:
        if not self.reachable:
            self.failures += 1
            raise urllib.error.URLError("no route to Central")
        answer = self.test.client.post(path, json=payload, headers={"Authorization": "Bearer " + self.token})
        if answer.status_code >= 400:
            raise urllib.error.HTTPError(path, answer.status_code, answer.text, None, None)
        self.failures, self.last_success = 0, time.time()
        return answer.json()

    def heartbeat(self) -> None:
        try:
            answer = self.call("/api/v1/agents/heartbeat", {"state": STATE})
        except urllib.error.URLError:
            return
        if isinstance(answer.get("relay2"), dict):
            self.relay2 = answer["relay2"]


@unittest.skipIf(nodes is None, "cryptography is not installed")
class AgentRelayTest(CentralTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import os

        import relay_keys

        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        relay_keys.init(Path(directory.name) / "keys")
        os.environ[relay_keys.CONFIG_KEY] = str(Path(directory.name) / "keys")
        cls.addClassCleanup(os.environ.pop, relay_keys.CONFIG_KEY, None)

    def setUp(self):
        super().setUp()
        # One round stands for the time between two attempts: no waiting inside the test.
        patches = ((nodes, "PING_SECONDS", 0), (nodes, "STATUS_SECONDS", 10**12), (nodes, "BACKOFF", (0,) * 7))
        for target, name, value in patches:
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        with self.connect() as conn:
            for table in (
                "agent_relay_links",
                "agent_relay_nodes",
                "agent_relay_registrations",
                "agent_relay_sequences",
                "agent_relay_stats",
                "agent_relay_certificates",
            ):
                conn.execute(f"DELETE FROM {table}")
            conn.execute("DELETE FROM system_settings WHERE setting_key='agent_relay'")
        self.boss = self.signed_in()["token"]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

        organization = self.main_organization()
        first, _ = self.tree(organization, agent_token=TOKENS["a"])
        self.servers = {"a": first}
        with self.connect() as conn:
            conn.execute("UPDATE servers SET name='a', management_ip='127.0.0.1' WHERE id=%s", (first,))
            for name in NAMES[1:]:
                self.servers[name] = conn.execute(
                    """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name, management_ip)
                       SELECT organization_id, data_center_id, network_zone_id, %s, '127.0.0.1' FROM servers
                       WHERE id=%s RETURNING id""",
                    (name, first),
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO server_agents (server_id, agent_status, agent_token_hash) VALUES (%s,'active',%s)",
                    (self.servers[name], hashlib.sha256(TOKENS[name].encode()).hexdigest()),
                )
        self.public = {
            n: self.scalar("SELECT public_id::text FROM servers WHERE id=%s", s) for n, s in self.servers.items()
        }
        self.admin("PUT", "/api/v1/admin/relay/settings", {"enabled": True})
        self.links = {}
        self.nodes = {}
        for name in NAMES:
            transit = name != "c"
            self.admin(
                "PUT",
                f"/api/v1/admin/relay/nodes/{self.public[name]}",
                {
                    "enabled": True,
                    "accept_transit": transit,
                    "forward_transit": transit,
                    "port": free_port(),
                    "listen_addresses": ["127.0.0.1"],
                },
            )
            self.register(name)
        for sender, receiver in (("c", "b"), ("b", "a"), ("d", "b")):
            self.link(sender, receiver)
        for name in NAMES:
            self.start(name)
        self.addCleanup(self.stop_all)

    # ------------------------------------------------------------------ help

    def admin(self, method, path, body):
        answer = self.client.request(method, path, json=body, headers={"Authorization": "Bearer " + self.boss})
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def link(self, sender, receiver, **options):
        self.admin(
            "PUT",
            "/api/v1/admin/relay/links",
            {"from_server": self.public[sender], "to_server": self.public[receiver], **options},
        )

    def register(self, name, new_key=False):
        token = self.admin("POST", "/api/v1/admin/relay/registrations", {"server": self.public[name]})["token"]
        root = self.root / name
        csr = identities.make_request(root, new_key=new_key).decode()
        answer = self.client.post("/api/v1/agents/relay/register", json={"token": token, "csr": csr})
        self.assertEqual(answer.status_code, 200, answer.text)
        again = identities.load(root) is not None
        installed = identities.install(answer.json(), root)
        if again and name in self.nodes:  # as serverguard_agent.py relay-install does
            self.nodes[name].outbox.drop_transit()
        return installed

    def start(self, name):
        root = self.root / name
        link = self.nodes[name].central if name in self.nodes else CentralLink(self, TOKENS[name])
        outbox = self.nodes[name].outbox if name in self.nodes else Outbox(root / "outbox.sqlite3")
        if name in self.nodes:
            self.nodes[name].stop()
        self.nodes[name] = nodes.RelayNode(identities.load(root), outbox, link, root, make_event)
        link.heartbeat()

    def restart(self, name):
        """As after a reboot: everything in memory is gone, the files stay."""
        old = self.nodes.pop(name)
        old.stop()
        old.outbox.close()
        root = self.root / name
        link = CentralLink(self, TOKENS[name])
        link.reachable = old.central.reachable
        self.nodes[name] = nodes.RelayNode(
            identities.load(root), Outbox(root / "outbox.sqlite3"), link, root, make_event
        )

    def stop_all(self):
        for node in self.nodes.values():
            node.stop()
            node.outbox.close()

    def cut(self, *names):
        for name in names:
            self.nodes[name].central.reachable = False
            self.nodes[name].central.failures = nodes.FAILURES_BEFORE_RELAY
            self.nodes[name].central.last_success = None

    def rounds(self, count=4, only=NAMES):
        for _ in range(count):
            for name in only:
                node = self.nodes[name]
                node.central.heartbeat()
                node.tick()

    def add_event(self, name, username="backup2"):
        event = make_event("user_management", "user_created", {"username": username})
        self.nodes[name].outbox.add([event])
        return event["event_id"]

    def journal(self, event_id):
        with self.connect() as conn:
            return conn.execute(
                "SELECT delivery_path, origin_seq FROM security_events WHERE public_id=%s", (event_id,)
            ).fetchall()

    def waiting(self, name):
        return [e["event_id"] for e in self.nodes[name].outbox.events()]

    # ------------------------------------------------------------- the ways

    def test_isolated_server_reaches_central_through_two_neighbours(self):
        self.cut("b", "c", "d")
        event_id = self.add_event("c")
        self.rounds()
        ((path, seq),) = self.journal(event_id)
        self.assertEqual([hop["name"] for hop in path], ["b", "a"])
        self.assertEqual(seq, 1)
        # The receipt of Central came back c <- b <- a, and only then the event left c.
        self.assertEqual(self.waiting("c"), [])
        self.assertEqual(self.nodes["b"].outbox.transit_count() + self.nodes["a"].outbox.transit_count(), 0)

    def test_custody_is_not_delivery(self):
        self.cut("b", "c", "d")
        self.nodes["a"].stop()
        with mock.patch.object(self.nodes["a"], "tick"):  # a is down
            event_id = self.add_event("c")
            self.rounds(2)
        self.assertEqual(self.nodes["b"].outbox.transit_count(), 1)  # b took it ...
        self.assertEqual(self.waiting("c"), [event_id])  # ... but c keeps it: no receipt yet
        self.assertEqual(self.journal(event_id), [])

    def test_neighbour_down_events_wait_and_survive_restarts(self):
        self.cut("b", "c", "d")
        self.nodes["a"].central.reachable = False  # a lost Central too
        self.cut("a")
        events = [self.add_event("c", f"u{i}") for i in range(3)]
        self.rounds(3)
        self.assertEqual(self.journal(events[0]), [])
        for name in ("a", "b", "c"):  # every server reboots
            self.restart(name)
        self.nodes["a"].central.reachable = True
        self.nodes["a"].central.failures = 0
        self.rounds(5)
        for event_id in events:
            self.assertEqual(len(self.journal(event_id)), 1, event_id)
        self.assertEqual(self.waiting("c"), [])

    def test_direct_way_comes_first_and_numbers_stay_whole(self):
        self.cut("b", "c", "d")
        first = self.add_event("c", "via-relay")
        self.rounds()
        self.assertEqual(len(self.journal(first)), 1)
        # c reaches Central again: its queue goes the direct way, with its numbers.
        from sg_agent.core.events import EventQueue

        queue = EventQueue.__new__(EventQueue)
        queue.outbox, queue.direct_allowed = self.nodes["c"].outbox, True
        second = self.add_event("c", "direct")
        link = CentralLink(self, TOKENS["c"])
        queue.send(link)
        ((path, _),) = self.journal(second)
        self.assertIsNone(path)
        third = self.add_event("c", "via-relay-again")
        self.rounds()
        self.assertEqual(len(self.journal(third)), 1)
        gaps = self.scalar(
            """SELECT gaps::text FROM agent_relay_sequences s JOIN server_agents a ON a.id=s.agent_id
                              WHERE a.server_id=%s""",
            self.servers["c"],
        )
        self.assertEqual(gaps, "{}")  # number 2 went directly: no gap

    def test_policy_can_forbid_the_direct_way(self):
        self.admin("PUT", f"/api/v1/admin/relay/nodes/{self.public['c']}", {"direct_allowed": False})
        self.cut("b", "d")
        self.nodes["c"].central.heartbeat()
        self.nodes["c"].tick()
        self.assertFalse(self.nodes["c"].config.direct_allowed)
        event_id = self.add_event("c")
        self.rounds()
        ((path, _),) = self.journal(event_id)
        self.assertEqual([hop["name"] for hop in path], ["b", "a"])  # although c could reach Central

    def test_no_duplicates_when_the_same_event_goes_twice(self):
        self.cut("b", "c", "d")
        event_id = self.add_event("c")
        self.rounds(1, only=("c", "b"))
        # c's receipt is late: it sends the same event once more.
        self.nodes["c"].outbox.back_to_pending(time.time() + nodes.RECEIPT_TIMEOUT + 1)
        self.rounds()
        self.assertEqual(len(self.journal(event_id)), 1)
        self.assertEqual(self.waiting("c"), [])

    def test_loops_end(self):
        self.cut("a", "b", "c", "d")
        self.link("b", "d")  # b <-> d, neither can reach Central
        self.nodes["a"].stop()
        for name in ("b", "d"):
            self.nodes[name].central.reachable = True
            self.nodes[name].central.heartbeat()
            self.cut(name)
        event_id = self.add_event("c")
        sent = []
        original = nodes.RelayNode.exchange

        def counting(node, peer, kind, **fields):
            if kind == "EVENTS":
                sent.append((node.me, peer["agent"]))
            return original(node, peer, kind, **fields)

        with mock.patch.object(nodes.RelayNode, "exchange", counting), mock.patch.object(self.nodes["a"], "tick"):
            self.rounds(8, only=("c", "b", "d"))
        # c -> b -> d, and d cannot give it back to b: it is in the list of hops.
        held = {name: self.nodes[name].outbox.transit_count() for name in ("b", "d")}
        self.assertEqual(sum(held.values()), 1, held)
        self.assertLessEqual(len(sent), 4, sent)
        self.assertEqual(self.journal(event_id), [])

    def test_isolated_nodes_learn_their_new_configuration_from_neighbours(self):
        self.cut("b", "c", "d")
        self.rounds(1)  # the configurations they had before they were cut off
        before = {name: self.nodes[name].config.config["version"] for name in ("b", "c")}
        d = self.nodes["d"].me
        self.link("c", "d")  # decided in Central while b and c cannot reach it
        self.link("b", "d")
        self.rounds(3)
        c, b = self.nodes["c"].config, self.nodes["b"].config
        self.assertTrue((c.peer(d) or {}).get("send"), c.config.get("peers"))
        self.assertTrue((b.peer(d) or {}).get("send"), b.config.get("peers"))
        for name, config in (("b", b), ("c", c)):
            self.assertGreater(config.config["version"], before[name])
            self.assertTrue(config.fresh())  # valid_until moves on as well: b keeps taking transit
        # Kept on disk: after a reboot the newest configuration is still there.
        self.restart("c")
        self.assertTrue((self.nodes["c"].config.peer(d) or {}).get("send"))

    def test_configuration_from_a_neighbour_has_to_be_signed_by_central_for_this_node(self):
        self.cut("b", "c", "d")
        self.rounds(1)
        b, c = self.nodes["b"], self.nodes["c"]
        own = dict(c.config._signed["config"])
        body = {k: v for k, v in own.items() if k != "sig"}
        body.update(version=body["version"] + 1, peers=[])  # b would like to cut c off
        forged = rc.sign_document(b.identity.key, "relay_config", body)
        for_another = self.nodes["a"].config._signed["config"]
        self.assertFalse(c.config.accept({"config": forged}))
        self.assertFalse(c.config.accept({"config": for_another}))
        self.assertEqual(c.config.accept_downstream([forged]), 0)
        self.assertTrue(c.config.peers("send"))

    def test_lost_central_is_reported_and_the_outage_logged_when_back(self):
        patch = mock.patch.object(nodes, "STATUS_SECONDS", 300)  # the other tests switch status reports off
        patch.start()
        self.addCleanup(patch.stop)
        self.rounds(1)
        self.cut("c")
        self.nodes["c"].central.last_error = urllib.error.URLError("timed out")
        self.rounds(4)
        with self.connect() as conn:
            (details,) = conn.execute(
                """SELECT details FROM security_events WHERE event_type='central_unreachable' AND server_id=%s""",
                (self.servers["c"],),
            ).fetchone()
        self.assertEqual(details["chain"], "c → b → Central")  # b reaches Central itself here
        # Central is back for c: its log of the outage goes the direct way.
        link = self.nodes["c"].central
        link.reachable, link.failures, link.last_success = True, 0, time.time()
        from sg_agent.core.events import EventQueue

        queue = EventQueue.__new__(EventQueue)
        queue.outbox, queue.direct_allowed = self.nodes["c"].outbox, True
        self.rounds(1, only=("c",))
        queue.send(link)
        with self.connect() as conn:
            logged = conn.execute(
                "SELECT details FROM security_events WHERE event_type='central_outage_log' AND server_id=%s",
                (self.servers["c"],),
            ).fetchall()
        self.assertEqual(len(logged), 1)
        self.assertGreaterEqual(len(logged[0][0]["attempts"]), 1)
        self.assertFalse((self.root / "c" / "outage.json").exists())

    def test_unknown_agent_is_refused(self):
        other_key, other_ca = rc.new_ca("Somebody else")
        stranger = rc.new_identity()
        certificate = rc.issue_agent(other_key, other_ca, stranger.public_key(), str(uuid.uuid4()), str(uuid.uuid4()))
        files = self.root / "stranger"
        files.mkdir()
        (files / "c.pem").write_bytes(rc.certificate_pem(certificate))
        (files / "k.pem").write_bytes(rc.private_pem(stranger))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.load_cert_chain(files / "c.pem", files / "k.pem")
        self.rounds(1, only=("b",))
        port = self.nodes["b"].config.port
        with (
            self.assertRaises((ssl.SSLError, OSError, protocol.ProtocolError)),
            socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
            context.wrap_socket(raw) as tls,
        ):
            protocol.send(tls, "HELLO", agent="x")
            protocol.receive(tls)
        self.assertEqual(self.nodes["b"].outbox.transit_count(), 0)

    def test_registered_agent_that_is_no_neighbour_is_refused(self):
        self.cut("b", "c", "d")
        self.rounds(1, only=("b",))
        a = self.nodes["a"]
        peer_b = {"agent": self.nodes["b"].me, "address": "127.0.0.1", "port": self.nodes["b"].config.port}
        # a is a real agent with a valid certificate, but no link a -> b exists.
        a.config.config = {**a.config.config, "peers": [{**peer_b, "send": True}]}
        envelope = a.seal([{**make_event("x", "user_created", {}), "seq": 1}])
        self.assertIsNone(a.exchange(peer_b, "EVENTS", envelopes=envelope))
        self.assertEqual(self.nodes["b"].outbox.transit_count(), 0)

    def test_compromised_neighbour_cannot_change_or_invent_events(self):
        self.cut("b", "c", "d")
        b, a = self.nodes["b"], self.nodes["a"]
        self.rounds(1, only=("a", "b", "c"))  # a listens, b and c have their configuration
        genuine = self.nodes["c"].seal([{**make_event("x", "user_created", {"username": "eve"}), "seq": 1}])[0]
        carried = rc.add_hop(genuine, b.identity.key, b.me, time.time())
        ct = bytearray(rc.unb64(carried["enc"]["ct"]))
        ct[0] ^= 1
        changed = {**carried, "enc": {**carried["enc"], "ct": rc.b64(bytes(ct))}}
        invented = rc.add_hop(
            rc.seal(
                make_event("x", "user_deleted", {}),
                agent=self.nodes["c"].me,
                server=self.nodes["c"].identity.server,
                seq=2,
                identity=b.identity.key,
                certificate_der=b.identity.certificate_der,
                kid=b.config.event_key()[0],
                event_key=b.config.event_key()[1],
                now=time.time(),
            ),
            b.identity.key,
            b.me,
            time.time(),
        )
        peer_a = next(p for p in b.config.peers("send") if p["agent"] == a.me)
        results = b.exchange(peer_a, "EVENTS", envelopes=[changed, invented])
        self.assertEqual(
            [r["result"] for r in results],
            ["rejected:the signature of the source does not match", "rejected:certificate_of_another_agent"],
        )
        self.assertEqual(a.outbox.transit_count(), 0)

    def test_revoked_neighbour_is_cut_off(self):
        self.cut("b", "c", "d")
        self.admin("POST", f"/api/v1/admin/relay/nodes/{self.public['b']}/revoke", {"reason": "server taken over"})
        self.rounds(1, only=("a",))  # a learns it from Central
        self.assertTrue(self.nodes["a"].config.revoked(serial=self.nodes["b"].identity.serial))
        self.add_event("c")
        self.rounds(3, only=("c", "b"))
        self.assertEqual(self.nodes["a"].outbox.transit_count(), 0)
        state = self.nodes["b"].peer_state(self.nodes["a"].me)
        self.assertGreater(state.failures, 0)

    def test_certificate_is_renewed_through_neighbours(self):
        self.cut("b", "c", "d")
        c = self.nodes["c"]
        old = c.identity.serial
        with mock.patch.object(identities.Identity, "renewal_due", lambda self, now: self.serial == old):
            self.rounds(4)
        self.assertNotEqual(c.identity.serial, old)
        self.assertFalse((self.root / "c" / "next.key").exists())
        event_id = self.add_event("c")  # the new key works at once, also in TLS
        self.rounds()
        self.assertEqual(len(self.journal(event_id)), 1)

    def test_recovery_after_compromise(self):
        self.cut("b", "c", "d")
        queued = self.add_event("c", "before-the-compromise")
        self.admin("POST", f"/api/v1/admin/relay/nodes/{self.public['c']}/revoke", {"reason": "key stolen"})
        self.rounds(2, only=("c", "b", "a"))
        self.assertEqual(self.journal(queued), [])  # nothing signed with the stolen key counts
        # Desktop registers the server once more, with a new key.
        self.nodes["c"].stop()
        self.register("c", new_key=True)
        self.start("c")
        self.cut("c")
        self.rounds()
        self.assertEqual(len(self.journal(queued)), 1)
        details = self.scalar("SELECT details FROM security_events WHERE event_type='relay_events_resealed'")
        self.assertEqual(details["event_ids"], [queued])


if __name__ == "__main__":
    unittest.main()
