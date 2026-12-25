"""A report that reaches Central through a neighbour. Needs SERVERGUARD_TEST_DSN."""

import hashlib
import time
import unittest
import uuid

from sg_agent.core import relay

from tests.central import CentralTest

TOKENS = {"web": "web-token" * 6, "gate": "gate-token" * 6}


class RelayApiTest(CentralTest):
    def setUp(self):
        super().setUp()
        self.connections = self.api.app.state.connection_map
        with self.connect() as conn:
            conn.execute("DELETE FROM system_settings WHERE setting_key IN ('connection_map','relay_mesh_key')")
        organization = self.main_organization()
        web, web_id = self.tree(organization, agent_token=TOKENS["web"])
        with self.connect() as conn:
            conn.execute("UPDATE servers SET name='web', management_ip='10.0.0.1' WHERE id=%s", (web,))
            gate, gate_id = conn.execute(
                """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name, management_ip)
                   SELECT organization_id, data_center_id, network_zone_id, 'gate', '10.0.0.2'
                   FROM servers WHERE id=%s RETURNING id, public_id""",
                (web,),
            ).fetchone()
            conn.execute(
                "INSERT INTO server_agents (server_id, agent_status, agent_token_hash) VALUES (%s,'active',%s)",
                (gate, hashlib.sha256(TOKENS["gate"].encode()).hexdigest()),
            )
        self.ids = {"web": str(web_id), "gate": str(gate_id)}

    def heartbeat(self, name):
        state = {
            "configuration_version": 1,
            "modules": [{"name": "relay", "title": "relay", "enabled": True}],
            "interval_seconds": 5,
            "security_scan_interval": 15,
        }
        answer = self.client.post(
            "/api/v1/agents/heartbeat",
            json={"state": state},
            headers={"Authorization": "Bearer " + TOKENS[name]},
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def configurations(self):
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO system_settings (setting_key, setting_value, description)
                   VALUES ('connection_map','{"relay_enabled": true}','t')"""
            )
        for name in TOKENS:
            self.heartbeat(name)
        self.connections.sweep()
        return {name: self.heartbeat(name)["relay"] for name in TOKENS}

    def packet(self, configs, stage="timeout"):
        report = {
            "id": str(uuid.uuid4()),
            "server": self.ids["web"],
            "sent_at": int(time.time()),
            "since": int(time.time()) - 60,
            "stage": stage,
            "error": "TimeoutError: timed out\n=== forged entry",
        }
        mac = relay.sign(configs["web"]["key"], report)
        hop = relay.hop_entry(configs["gate"]["key"], mac, self.ids["gate"], None)
        return {"report": report, "mac": mac, "hops": [hop]}

    def deliver(self, packet, carrier="gate"):
        return self.client.post(
            "/api/v1/agents/relay", json=packet, headers={"Authorization": "Bearer " + TOKENS[carrier]}
        )

    def test_off_until_an_administrator_turns_it_on(self):
        self.heartbeat("web")
        self.connections.sweep()
        self.assertEqual(self.heartbeat("web")["relay"], {"enabled": False})

    def test_neighbours_and_keys(self):
        configs = self.configurations()
        self.assertEqual(configs["web"]["peers"], [{"id": self.ids["gate"], "address": "10.0.0.2", "port": 47600}])
        self.assertEqual(configs["web"]["mesh_key"], configs["gate"]["mesh_key"])
        self.assertNotEqual(configs["web"]["key"], configs["gate"]["key"])

    def test_report_through_a_neighbour(self):
        configs = self.configurations()
        silent_since = "UPDATE server_agents SET last_heartbeat_at=NOW() - INTERVAL '1 hour' WHERE server_id IN (SELECT id FROM servers WHERE name='web')"
        with self.connect() as conn:
            conn.execute(silent_since)
            # The sweep counts silence only from its own start, so say it here.
            conn.execute("UPDATE servers SET status='offline' WHERE name='web'")
        packet = self.packet(configs)
        self.assertEqual(self.deliver(packet).json(), {"success": True, "stored": 1})
        self.assertEqual(self.deliver(packet).json(), {"success": True, "stored": 0})
        self.assertEqual(self.deliver(self.packet(configs)).json()["stored"], 0)  # the same trouble
        with self.connect() as conn:
            events = conn.execute(
                "SELECT severity, source, details->>'chain' FROM security_events WHERE event_type='central_unreachable'"
            ).fetchall()
            # The word of a neighbour is no sign of life.
            silent = conn.execute(
                """SELECT a.last_heartbeat_at < NOW() - INTERVAL '50 minutes' FROM server_agents a
                   JOIN servers s ON s.id=a.server_id WHERE s.name='web'"""
            ).fetchone()[0]
        self.assertEqual(events, [("critical", "relay", "web → gate → Central")])
        self.assertTrue(silent)

        self.connections.sweep()
        token = self.signed_in()["token"]
        nodes = self.get("/api/v1/infrastructure/map", token).json()["nodes"]
        web = next(node for node in nodes if node["name"] == "web")
        self.assertEqual(web["status"], "offline")
        self.assertEqual((web["route"]["path"], web["route"]["names"]), ([self.ids["gate"]], ["gate"]))

        report = "".join(p.read_text(encoding="utf-8") for p in (self.root / "logs" / "outage-reports").glob("*.log"))
        self.assertIn("web → gate → Central", report)
        self.assertNotIn("\n=== forged entry", report)

        self.heartbeat("web")  # the direct way works again: the chain is no longer shown
        nodes = self.get("/api/v1/infrastructure/map", token).json()["nodes"]
        self.assertIsNone(next(node for node in nodes if node["name"] == "web")["route"])

    def test_forged_reports_are_refused(self):
        configs = self.configurations()
        changed = self.packet(configs)
        changed["report"] = {**changed["report"], "stage": "dns"}
        invented_hop = self.packet(configs)
        invented_hop["hops"][0]["problem"] = {"stage": "dns"}
        for packet, carrier in ((changed, "gate"), (invented_hop, "gate"), (self.packet(configs), "web")):
            with self.subTest(carrier=carrier):
                self.assertEqual(self.deliver(packet, carrier).status_code, 403)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='central_unreachable'"), 0)

    def test_an_agent_cannot_write_the_news_itself(self):
        self.client.post(
            "/api/v1/agents/security-events",
            json={"events": [{"event_id": str(uuid.uuid4()), "event_type": "central_unreachable", "detected_at": 1}]},
            headers={"Authorization": "Bearer " + TOKENS["web"]},
        )
        self.assertEqual(
            self.scalar("SELECT event_type FROM security_events WHERE source='agent'"), "agent.central_unreachable"
        )


if __name__ == "__main__":
    unittest.main()
