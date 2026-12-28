"""Agent Relay v2 in Central: registration, envelopes through neighbours, receipts,
revocation and the administrators' API. Needs SERVERGUARD_TEST_DSN."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from tests.central import INSTALLER, CentralTest, switch_role

sys.path.insert(0, str(INSTALLER / "fastapi"))
try:
    import relay_crypto as rc
    import relay_keys
except ImportError:
    rc = None

TOKENS = {name: f"{name}-agent-token" * 4 for name in ("a", "b", "c", "plain")}


class Agent:
    """What an agent knows after its registration."""

    def __init__(self, name: str, answer: dict, identity) -> None:
        self.name = name
        self.agent, self.server = answer["agent"], answer["server"]
        self.identity = identity
        self.certificate = rc.unb64(answer["certificate"])
        self.ca = rc.load_certificate(rc.unb64(answer["ca"]))
        self.signer = rc.load_certificate(rc.unb64(answer["signer"]))
        self.seq = 0

    def seal(self, event: dict, trust: dict, **changes) -> dict:
        self.seq += 1
        key = trust["event_keys"][0]
        options = {
            "agent": self.agent,
            "server": self.server,
            "seq": self.seq,
            "identity": self.identity,
            "certificate_der": self.certificate,
            "kid": key["kid"],
            "event_key": rc.x25519_public(rc.unb64(key["x25519"])),
            "now": time.time(),
            **changes,
        }
        return rc.seal(event, **options)

    def carry(self, envelope: dict) -> dict:
        return rc.add_hop(envelope, self.identity, self.agent, time.time())


def event(kind: str = "user_created", **details) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": kind,
        "category": "user_management",
        "hostname": "acc-01",
        "agent_version": "1.9.0",
        "detected_at": time.time(),
        "details": details or {"username": "backup2"},
    }


@unittest.skipIf(rc is None, "cryptography is not installed")
class RelayV2ApiTest(CentralTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.keys = Path(directory.name) / "relay"
        relay_keys.init(cls.keys)
        os.environ[relay_keys.CONFIG_KEY] = str(cls.keys)
        cls.addClassCleanup(os.environ.pop, relay_keys.CONFIG_KEY, None)

    def setUp(self):
        super().setUp()
        with self.connect() as conn:
            for table in (
                "agent_relay_links",
                "agent_relay_nodes",
                "agent_relay_registrations",
                "agent_relay_sequences",
                "agent_relay_stats",
            ):
                conn.execute(f"DELETE FROM {table}")
            conn.execute("DELETE FROM agent_relay_certificates")
            conn.execute("DELETE FROM system_settings WHERE setting_key='agent_relay'")
        self.boss = self.signed_in()["token"]
        organization = self.main_organization()
        server, _ = self.tree(organization, agent_token=TOKENS["a"])
        self.servers = {}
        with self.connect() as conn:
            conn.execute("UPDATE servers SET name='a', management_ip='10.0.0.1' WHERE id=%s", (server,))
            self.servers["a"] = server
            for number, name in enumerate(("b", "c", "plain"), start=2):
                self.servers[name] = conn.execute(
                    """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name, management_ip)
                       SELECT organization_id, data_center_id, network_zone_id, %s, %s FROM servers WHERE id=%s
                       RETURNING id""",
                    (name, f"10.0.0.{number}", server),
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO server_agents (server_id, agent_status, agent_token_hash) VALUES (%s,'active',%s)",
                    (self.servers[name], hashlib.sha256(TOKENS[name].encode()).hexdigest()),
                )
        self.public = {
            name: self.scalar("SELECT public_id::text FROM servers WHERE id=%s", server)
            for name, server in self.servers.items()
        }
        self.put("/api/v1/admin/relay/settings", {"enabled": True})
        self.agents = {name: self.register(name, relay_only=name == "c") for name in ("a", "b", "c")}
        for name, transit in (("a", True), ("b", True), ("c", False)):
            self.put(
                f"/api/v1/admin/relay/nodes/{self.public[name]}",
                {"enabled": True, "accept_transit": transit, "forward_transit": transit},
            )
        self.link("c", "b")
        self.link("b", "a")
        self.trust = self.documents("a")["trust"]

    # ------------------------------------------------------------------ help

    def put(self, path, body, token=None, expect=200):
        answer = self.client.put(path, json=body, headers={"Authorization": "Bearer " + (token or self.boss)})
        if expect is not None:
            self.assertEqual(answer.status_code, expect, answer.text)
        return answer

    def link(self, sender, receiver, **options):
        return self.put(
            "/api/v1/admin/relay/links",
            {"from_server": self.public[sender], "to_server": self.public[receiver], **options},
        )

    def registration(self, name, relay_only=False):
        answer = self.post(
            "/api/v1/admin/relay/registrations",
            {"server": self.public[name], "relay_only": relay_only},
            token=self.boss,
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["token"]

    def register(self, name, relay_only=False):
        identity = rc.new_identity()
        answer = self.post(
            "/api/v1/agents/relay/register",
            {"token": self.registration(name, relay_only), "csr": rc.make_csr(identity).decode()},
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        return Agent(name, answer.json(), identity)

    def heartbeat(self, name):
        state = {"configuration_version": 1, "modules": [], "interval_seconds": 5, "security_scan_interval": 15}
        answer = self.client.post(
            "/api/v1/agents/heartbeat", json={"state": state}, headers={"Authorization": "Bearer " + TOKENS[name]}
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def documents(self, name):
        documents = self.heartbeat(name)["relay2"]
        signer = rc.load_certificate(rc.unb64(documents["config"]["trust"]["signer_cert"]))
        rc.check_issued(signer, self.agents[name].ca)
        config = rc.verify_document(documents["config"], "relay_config", signer.public_key())
        trust = rc.verify_document(documents["trust"], "relay_trust", signer.public_key())
        return {"config": config, "trust": trust}

    def deliver(self, envelopes, carrier="a"):
        answer = self.client.post(
            "/api/v1/agents/relay/events",
            json={"envelopes": envelopes},
            headers={"Authorization": "Bearer " + TOKENS[carrier]},
        )
        return answer

    def through_b_and_a(self, envelope):
        return self.agents["a"].carry(self.agents["b"].carry(envelope))

    def results(self, answer):
        self.assertEqual(answer.status_code, 200, answer.text)
        return [item["result"] for item in answer.json()["results"]]

    def stored(self, event_id):
        return self.scalar("SELECT COUNT(*) FROM security_events WHERE public_id=%s", event_id)

    # --------------------------------------------------------- registration

    def test_registration_token_works_once(self):
        token = self.registration("plain")
        csr = rc.make_csr(rc.new_identity()).decode()
        first = self.post("/api/v1/agents/relay/register", {"token": token, "csr": csr})
        self.assertEqual(first.status_code, 200, first.text)
        again = self.post("/api/v1/agents/relay/register", {"token": token, "csr": csr})
        self.assertEqual(again.status_code, 401)

    def test_bad_request_burns_the_token(self):
        token = self.registration("plain")
        bad = self.post("/api/v1/agents/relay/register", {"token": token, "csr": "x" * 200})
        self.assertEqual(bad.status_code, 422)
        csr = rc.make_csr(rc.new_identity()).decode()
        self.assertEqual(self.post("/api/v1/agents/relay/register", {"token": token, "csr": csr}).status_code, 401)

    def test_expired_token_is_refused(self):
        token = self.registration("plain")
        with self.connect() as conn:
            conn.execute(
                "UPDATE agent_relay_registrations SET created_at=NOW() - INTERVAL '2 hours', "
                "expires_at=NOW() - INTERVAL '1 minute'"
            )
        csr = rc.make_csr(rc.new_identity()).decode()
        self.assertEqual(self.post("/api/v1/agents/relay/register", {"token": token, "csr": csr}).status_code, 401)

    def test_certificate_names_the_agent_and_its_server(self):
        c = self.agents["c"]
        certificate = rc.load_certificate(c.certificate)
        self.assertEqual(rc.identity_of(certificate), (c.agent, c.server))
        self.assertEqual(c.server, self.public["c"])
        rc.check_issued(certificate, c.ca)
        self.assertEqual(certificate.public_key().public_bytes_raw(), c.identity.public_key().public_bytes_raw())

    # ---------------------------------------------------------- configuration

    def test_heartbeat_brings_a_signed_configuration(self):
        config = self.documents("b")["config"]
        self.assertTrue(config["enabled"] and config["accept_transit"] and config["forward_transit"])
        self.assertEqual(config["port"], 51821)
        peers = {peer["agent"]: peer for peer in config["peers"]}
        self.assertTrue(peers[self.agents["a"].agent]["send"])
        self.assertTrue(peers[self.agents["c"].agent]["receive"])
        self.assertEqual(peers[self.agents["a"].agent]["address"], "10.0.0.1")

    def test_agents_without_relay_get_nothing_new(self):
        self.assertNotIn("relay2", self.heartbeat("plain"))

    def test_switched_off_relay_says_so_and_takes_nothing(self):
        self.put("/api/v1/admin/relay/settings", {"enabled": False})
        self.assertFalse(self.documents("a")["config"]["enabled"])
        envelope = self.through_b_and_a(self.agents["c"].seal(event(), self.trust))
        self.assertEqual(self.deliver([envelope]).status_code, 403)

    # ----------------------------------------------------------------- events

    def test_event_through_two_neighbours_is_stored_once_with_its_way(self):
        original = event()
        envelope = self.through_b_and_a(self.agents["c"].seal(original, self.trust))
        answer = self.deliver([envelope])
        self.assertEqual(self.results(answer), ["stored"])
        with self.connect() as conn:
            row = conn.execute(
                """SELECT e.event_type, e.details, e.delivery_path, e.origin_seq, e.server_id
                   FROM security_events e WHERE e.public_id=%s""",
                (original["event_id"],),
            ).fetchone()
        self.assertEqual(row[0], "user_created")
        self.assertEqual(row[1], {"username": "backup2"})
        self.assertEqual([hop["name"] for hop in row[2]], ["b", "a"])
        self.assertEqual((row[3], row[4]), (1, self.servers["c"]))

        journal = self.get("/api/v1/admin/events", self.boss).json()["events"]
        (shown,) = [e for e in journal if e["public_id"] == original["event_id"]]
        self.assertEqual((shown["delivery"], shown["delivery_path"]), ("neighbours", ["b", "a"]))

        # The receipt is for the source and proves Central has it.
        (receipt,) = answer.json()["receipts"]
        body = rc.verify_document(receipt, "receipt", self.agents["c"].signer.public_key())
        self.assertEqual((body["agent"], body["event_ids"]), (self.agents["c"].agent, [original["event_id"]]))

        # Again by the same way, or by another, or straight from the server: still one record.
        self.assertEqual(self.results(self.deliver([envelope])), ["duplicate"])
        self.link("c", "a")
        direct = self.agents["a"].carry(self.agents["c"].seal(original, self.trust))
        self.assertEqual(self.results(self.deliver([direct])), ["duplicate"])
        self.client.post(
            "/api/v1/agents/security-events",
            json={"events": [original]},
            headers={"Authorization": "Bearer " + TOKENS["a"]},
        )
        self.assertEqual(self.stored(original["event_id"]), 1)

    def test_a_carrier_cannot_change_forge_or_reroute(self):
        c, b, a = (self.agents[name] for name in "cba")
        genuine = c.seal(event(), self.trust)
        ct = bytearray(rc.unb64(genuine["enc"]["ct"]))
        ct[3] ^= 0x40
        changed = {**genuine, "enc": {**genuine["enc"], "ct": rc.b64(bytes(ct))}}
        # b seals an event in the name of c, with its own key.
        impostor = rc.seal(
            event(),
            agent=c.agent,
            server=c.server,
            seq=1,
            identity=b.identity,
            certificate_der=b.certificate,
            kid=self.trust["event_keys"][0]["kid"],
            event_key=rc.x25519_public(rc.unb64(self.trust["event_keys"][0]["x25519"])),
            now=time.time(),
        )
        own_certificate_other_name = {**impostor, "cert": rc.b64(c.certificate)}
        skipped = a.carry(c.seal(event(), self.trust))  # c -> a is no allowed link
        not_last = b.carry(c.seal(event(), self.trust))  # carried by b, handed in by a
        forged_hop = rc.add_hop(b.carry(c.seal(event(), self.trust)), rc.new_identity(), a.agent, time.time())
        cases = {
            "tampered": a.carry(b.carry(changed)),
            "impostor": a.carry(b.carry(impostor)),
            "certificate": a.carry(b.carry(own_certificate_other_name)),
            "link": skipped,
            "carrier": not_last,
            "hop": forged_hop,
        }
        answer = self.deliver(list(cases.values()))
        results = dict(zip(cases, self.results(answer), strict=True))
        expected = {
            "tampered": "rejected:the signature of the source does not match",  # signed ciphertext: caught before decryption
            "impostor": "rejected:certificate_of_another_agent",
            "certificate": "rejected:the signature of the source does not match",
            "link": "rejected:link_not_allowed",
            "carrier": "rejected:carrier_not_last_hop",
            "hop": "rejected:the entry of hop 2 does not match",
        }
        self.assertEqual(results, expected)
        self.assertEqual(answer.json()["receipts"], [])
        details = self.scalar(
            "SELECT details FROM security_events WHERE event_type='relay_tamper_detected' AND server_id=%s",
            self.servers["a"],
        )
        self.assertEqual(details["count"], len(cases))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='user_created'"), 0)

    def test_loops_and_long_ways_are_refused(self):
        c, b, a = (self.agents[name] for name in "cba")
        self.link("a", "b")
        looped = a.carry(b.carry(a.carry(b.carry(c.seal(event(), self.trust)))))
        short = c.seal(event(), self.trust, max_hops=1)
        results = self.results(self.deliver([looped, a.carry(b.carry(short))]))
        self.assertEqual(results[0], "rejected:loop")
        self.assertTrue(results[1].startswith("rejected:"))

    def test_a_server_cannot_imitate_events_of_central(self):
        envelope = self.through_b_and_a(self.agents["c"].seal(event("relay_tamper_detected"), self.trust))
        self.assertEqual(self.results(self.deliver([envelope])), ["stored"])
        kinds = {row[0] for row in self.connect().execute("SELECT event_type FROM security_events").fetchall()}
        self.assertIn("agent.relay_tamper_detected", kinds)

    def test_missing_numbers_become_one_event(self):
        c = self.agents["c"]
        first = self.through_b_and_a(c.seal(event(), self.trust))
        c.seq += 2  # numbers 2 and 3 never arrive
        later = self.through_b_and_a(c.seal(event(), self.trust))
        self.assertEqual(self.results(self.deliver([first, later])), ["stored", "stored"])
        agent_id = self.scalar("SELECT id FROM server_agents WHERE server_id=%s", self.servers["c"])
        with self.connect() as conn:  # an hour later
            conn.execute(
                """UPDATE agent_relay_nodes SET state = jsonb_set(state, '{gaps_opened,2-4}', to_jsonb(%s::float8))
                   WHERE agent_id=%s""",
                (time.time() - 7200, agent_id),
            )
        self.deliver([self.through_b_and_a(c.seal(event(), self.trust))])
        self.deliver([self.through_b_and_a(c.seal(event(), self.trust))])
        missing = (
            self.connect()
            .execute("SELECT details FROM security_events WHERE event_type='relay_events_missing'")
            .fetchall()
        )
        self.assertEqual([row[0] for row in missing], [{"missing": ["2-4"]}])

    # ----------------------------------------- renewal, revocation, recovery

    def test_certificate_is_renewed_through_the_relay(self):
        c = self.agents["c"]
        new_identity = rc.new_identity()
        renewal = event("relay_cert_renew", csr=rc.make_csr(new_identity).decode())
        answer = self.deliver([self.through_b_and_a(c.seal(renewal, self.trust))])
        self.assertEqual(self.results(answer), ["stored"])
        (receipt,) = answer.json()["receipts"]
        body = rc.verify_document(receipt, "receipt", c.signer.public_key())
        renewed = rc.load_certificate(rc.unb64(body["renewed"][renewal["event_id"]]))
        self.assertEqual(rc.identity_of(renewed), (c.agent, c.server))
        self.assertEqual(self.stored(renewal["event_id"]), 0)  # not a journal entry

        # Both keys work until the old certificate ends.
        c.identity, c.certificate = new_identity, rc.certificate_der(renewed)
        self.assertEqual(self.results(self.deliver([self.through_b_and_a(c.seal(event(), self.trust))])), ["stored"])
        replaces = self.scalar("SELECT replaces FROM agent_relay_certificates WHERE serial=%s", rc.serial(renewed))
        self.assertIsNotNone(replaces)

    def test_revoked_source_is_refused_whatever_time_it_claims(self):
        c = self.agents["c"]
        delivered = self.through_b_and_a(c.seal(event(), self.trust))
        self.assertEqual(self.results(self.deliver([delivered])), ["stored"])
        waiting = self.through_b_and_a(c.seal(event(), self.trust))
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1800))
        answer = self.post(
            f"/api/v1/admin/relay/nodes/{self.public['c']}/revoke",
            {"reason": "key stolen", "compromised_since": since},
            token=self.boss,
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(answer.json()["suspicious_events"], 1)  # the one already stored, for people to check
        # A thief dates its envelope back: refused like everything else signed with that key.
        backdated = self.through_b_and_a(c.seal(event(), self.trust, now=time.time() - 3000))
        self.assertEqual(self.results(self.deliver([waiting, backdated])), ["rejected:revoked", "rejected:revoked"])
        serial = rc.serial(rc.load_certificate(c.certificate))
        self.assertIn(serial, self.documents("a")["trust"]["revoked_serials"])

        # Recovery: a new registration gives a new key that works again.
        self.agents["c"] = self.register("c", relay_only=True)
        fresh = self.through_b_and_a(self.agents["c"].seal(event(), self.trust))
        self.assertEqual(self.results(self.deliver([fresh])), ["stored"])

    def test_revoked_carrier_hop_is_refused(self):
        answer = self.post(
            f"/api/v1/admin/relay/nodes/{self.public['b']}/revoke", {"reason": "server taken over"}, token=self.boss
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        envelope = self.through_b_and_a(self.agents["c"].seal(event(), self.trust))
        self.assertEqual(self.results(self.deliver([envelope])), ["rejected:hop_revoked"])

    def test_whole_agent_revoked_through_the_protected_operation(self):
        with self.connect() as conn:
            conn.execute("UPDATE server_agents SET agent_status='revoked' WHERE server_id=%s", (self.servers["c"],))
        envelope = self.through_b_and_a(self.agents["c"].seal(event(), self.trust))
        self.assertEqual(self.results(self.deliver([envelope])), ["rejected:source_revoked"])
        self.assertIn(self.agents["c"].agent, self.documents("a")["trust"]["revoked_agents"])

    # ------------------------------------------- what relay v1 did, now in v2

    def test_server_without_central_says_why_through_neighbours(self):
        c = self.agents["c"]
        status = event("relay_status", distance=2, central={"stage": "timeout", "error": "TimeoutError", "since": 1})
        self.assertEqual(self.results(self.deliver([self.through_b_and_a(c.seal(status, self.trust))])), ["stored"])
        again = event("relay_status", distance=2, central={"stage": "timeout", "error": "TimeoutError", "since": 1})
        self.deliver([self.through_b_and_a(c.seal(again, self.trust))])  # repeated: still one event
        with self.connect() as conn:
            rows = conn.execute(
                """SELECT severity, details FROM security_events
                   WHERE event_type='central_unreachable' AND server_id=%s""",
                (self.servers["c"],),
            ).fetchall()
            route = conn.execute("SELECT metadata->'relay' FROM servers WHERE id=%s", (self.servers["c"],)).fetchone()[
                0
            ]
        self.assertEqual(len(rows), 1)
        severity, details = rows[0]
        self.assertEqual((severity, details["chain"]), ("critical", "c → b → a → Central"))
        self.assertIn("не отвечает", details["cause"])
        self.assertEqual((route["path"], route["stage"]), ([self.public["b"], self.public["a"]], "timeout"))
        self.assertEqual(self.stored(status["event_id"]), 0)  # a status is no journal entry itself

    def test_agents_of_relay_v1_are_told_to_switch_it_off(self):
        state = {
            "configuration_version": 1,
            "modules": [{"name": "relay", "title": "relay", "enabled": True}],
            "interval_seconds": 5,
            "security_scan_interval": 15,
        }
        answer = self.client.post(
            "/api/v1/agents/heartbeat", json={"state": state}, headers={"Authorization": "Bearer " + TOKENS["plain"]}
        ).json()
        self.assertEqual(answer["relay"], {"enabled": False})
        self.assertEqual(self.get("/api/v1/admin/relay/settings", self.boss).json()["v1_servers"], ["plain"])
        self.assertNotIn("relay", self.heartbeat("plain"))  # without the module of v1: nothing
        old = self.client.post("/api/v1/agents/relay", json={}, headers={"Authorization": "Bearer " + TOKENS["a"]})
        self.assertIn(old.status_code, (404, 405))

    def test_migration_removes_the_keys_of_relay_v1(self):
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO system_settings (setting_key, setting_value, description)
                   VALUES ('relay_mesh_key', '{"key": "aa"}', 'v1')
                   ON CONFLICT (setting_key) WHERE organization_id IS NULL DO NOTHING"""
            )
            conn.execute('UPDATE server_agents SET metadata = metadata || \'{"relay_key": "bb"}\'::jsonb')
            conn.execute(
                """INSERT INTO system_settings (setting_key, setting_value, description)
                   VALUES ('connection_map', '{"relay_enabled": true, "relay_port": 47600, "check_interval": 30}', 'm')
                   ON CONFLICT (setting_key) WHERE organization_id IS NULL
                   DO UPDATE SET setting_value = EXCLUDED.setting_value"""
            )
            sql = (INSTALLER / "fastapi/migration_1.12.0_relay_v1_removed.sql").read_text(encoding="utf-8")
            conn.execute(sql.split("INSERT INTO schema_versions")[0])  # the version is there already
            self.assertIsNone(
                conn.execute("SELECT 1 FROM system_settings WHERE setting_key='relay_mesh_key'").fetchone()
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM server_agents WHERE metadata ? 'relay_key'").fetchone()[0], 0
            )
            self.assertEqual(
                conn.execute("SELECT setting_value FROM system_settings WHERE setting_key='connection_map'").fetchone()[
                    0
                ],
                {"check_interval": 30},
            )

    # ---------------------------------------------------------- administrators

    def test_administrators_see_the_registry(self):
        nodes = {n["server_name"]: n for n in self.get("/api/v1/admin/relay/nodes", self.boss).json()["nodes"]}
        self.assertEqual(set(nodes), {"a", "b", "c"})
        self.assertTrue(nodes["c"]["relay_only"])
        self.assertEqual(len(nodes["c"]["certificates"]), 1)
        links = self.get("/api/v1/admin/relay/links", self.boss).json()["links"]
        self.assertEqual({(link["from_name"], link["to_name"]) for link in links}, {("c", "b"), ("b", "a")})
        self.deliver([self.through_b_and_a(self.agents["c"].seal(event(), self.trust))])
        stats = {s["server_name"]: s for s in self.get("/api/v1/admin/relay/stats", self.boss).json()["servers"]}
        self.assertEqual((stats["c"]["originated"], stats["a"]["carried"]), (1, 1))
        for path in ("status", "undelivered", "errors", "settings"):
            self.assertEqual(self.get(f"/api/v1/admin/relay/{path}", self.boss).status_code, 200, path)

    def test_permissions_and_scope(self):
        olga = self.signed_in("olga")["token"]  # infrastructure administrator without access to these servers
        node = f"/api/v1/admin/relay/nodes/{self.public['b']}"
        self.assertEqual(self.put(node, {"enabled": False}, token=olga, expect=None).status_code, 403)
        self.assertEqual(
            self.put("/api/v1/admin/relay/settings", {"enabled": False}, token=olga, expect=None).status_code, 403
        )
        with self.connect() as conn:
            switch_role(conn, self.users["olga"][0], "viewer")
            conn.execute(
                "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)",
                (self.users["olga"][0], self.servers["b"]),
            )
        viewer = self.signed_in("olga")["token"]
        self.assertEqual(self.get("/api/v1/admin/relay/nodes", viewer).status_code, 200)
        self.assertEqual(self.put(node, {"enabled": False}, token=viewer, expect=None).status_code, 403)
        revoke = self.post(f"{node}/revoke", {"reason": "test"}, token=viewer)
        self.assertEqual(revoke.status_code, 403)
        self.assertTrue(
            self.scalar(
                "SELECT enabled FROM agent_relay_nodes n JOIN server_agents a ON a.id=n.agent_id WHERE a.server_id=%s",
                self.servers["b"],
            )
        )

    def test_changes_are_audited(self):
        actions = {row[0] for row in self.connect().execute("SELECT action FROM audit_logs").fetchall()}
        self.assertTrue(
            {"relay.settings", "relay.node", "relay.link", "relay.registration", "relay.register"} <= actions
        )


if __name__ == "__main__":
    unittest.main()
