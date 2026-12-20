"""Security event API tests against a real PostgreSQL database.

Needs fastapi, httpx, psycopg and a server where new databases may be made:

    SERVERGUARD_TEST_DSN=postgresql://... python3 -m unittest discover -s tests -t .

Skipped when SERVERGUARD_TEST_DSN is not set.
"""

import hashlib
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from tests.central import DSN, INSTALLER, SCHEMA, create_database

TOKENS = {"one": "a" * 48, "two": "b" * 48}


def event(event_type="ssh_key_added", at=1_700_000_000.5, **details):
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "category": "ssh_access",
        "hostname": "h",
        "agent_version": "1.2.0",
        "detected_at": at,
        "details": details,
    }


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class SecurityEventsApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        sys.path.insert(0, str(INSTALLER / "fastapi"))
        from infrastructure_api import register_infrastructure_routes

        database = create_database(cls)
        cls.connect = staticmethod(lambda: psycopg.connect(DSN, dbname=database))
        with cls.connect() as conn:
            conn.execute(SCHEMA.read_text(encoding="utf-8"))
            org = conn.execute("INSERT INTO organizations (name, slug) VALUES ('O','o') RETURNING id").fetchone()[0]
            dc = conn.execute(
                "INSERT INTO data_centers (organization_id, name) VALUES (%s,'D') RETURNING id", (org,)
            ).fetchone()[0]
            zone = conn.execute(
                """INSERT INTO network_zones (organization_id, data_center_id, name)
                                VALUES (%s,%s,'Z') RETURNING id""",
                (org, dc),
            ).fetchone()[0]
            cls.servers = {}
            for name, token in TOKENS.items():
                server = conn.execute(
                    """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name)
                                      VALUES (%s,%s,%s,%s) RETURNING id""",
                    (org, dc, zone, name),
                ).fetchone()[0]
                conn.execute(
                    """INSERT INTO server_agents (server_id, agent_status, agent_token_hash)
                             VALUES (%s,'active',%s)""",
                    (server, hashlib.sha256(token.encode()).hexdigest()),
                )
                cls.servers[name] = server
            cls.users = {}
            for name, is_super in (("boss", True), ("limited", False), ("norole", False)):
                cls.users[name] = conn.execute(
                    """INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status)
                    VALUES (%s,%s,'x',%s,TRUE,'active') RETURNING id""",
                    (name, name + "@example.com", is_super),
                ).fetchone()[0]
            role = conn.execute("SELECT id FROM roles WHERE LOWER(code)='viewer'").fetchone()
            role = (
                role
                or conn.execute("INSERT INTO roles (code, name) VALUES ('viewer','Viewer') RETURNING id").fetchone()
            )
            conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES (%s,%s)", (cls.users["limited"], role[0]))
            cls.public_ids = {
                name: str(conn.execute("SELECT public_id FROM servers WHERE id=%s", (server,)).fetchone()[0])
                for name, server in cls.servers.items()
            }
            conn.execute(
                """INSERT INTO admin_access_grants (user_id, scope_type, target_id)
                         VALUES (%s,'server',%s)""",
                (cls.users["limited"], cls.servers["one"]),
            )

        app = FastAPI()
        register_infrastructure_routes(
            app,
            get_database_connection=lambda: psycopg.connect(DSN, dbname=database, user="serverguard_app"),
            verify_token=lambda header: {"sub": header} if header else None,
        )
        cls.client = TestClient(app, client=("127.0.0.1", 50000))

    def setUp(self):
        with self.connect() as conn:
            conn.execute("DELETE FROM security_events")
            conn.execute("UPDATE server_agents SET metadata='{}', configuration_version=1, last_heartbeat_at=NULL")

    def send(self, *events, token=TOKENS["one"]):
        return self.client.post(
            "/api/v1/agents/security-events",
            content=json.dumps({"events": list(events)}),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )

    def journal(self, user="boss", **query):
        return self.client.get("/api/v1/admin/events", params=query, headers={"Authorization": str(self.users[user])})

    def test_stored_and_shown_once(self):
        item = event(username="root", file="/root/.ssh/authorized_keys")
        self.assertEqual(self.send(item).json()["stored"], 1)
        self.assertEqual(self.send(item).json(), {"success": True, "received": 1, "stored": 0})
        body = self.journal().json()
        self.assertEqual(body["pagination"]["total"], 1)
        shown = body["events"][0]
        self.assertEqual(
            (shown["public_id"], shown["username"], shown["level"], shown["details"]["server"]),
            (item["event_id"], "root", "WARNING", "one"),
        )
        self.assertEqual(shown["timestamp"], 1_700_000_000.5)

    def test_failed_logins(self):
        self.send(
            event("ssh_login_failed", source_ip="192.0.2.1", attempts=3, usernames=["a", "b"], last_at=1_600_000_000),
            event("ssh_login_failed", source_ip="fe80::1%eth0", attempts=50, usernames=["a"]),
        )
        brute, few = self.journal().json()["events"]
        self.assertEqual(
            (few["ip"], few["level"], few["username"], few["timestamp"]), ("192.0.2.1", "INFO", "a, b", 1_600_000_000)
        )
        self.assertEqual((brute["ip"], brute["level"]), ("fe80::1", "WARNING"))

    def test_odd_values_do_not_block_the_queue(self):
        response = self.send(
            event(
                "new_module_event",
                username="x\x00\udcff",
                source_ip="not an ip",
                occurred_at="yesterday",
                nested=[{"k\x00": "\ud800"}],
            )
        )
        self.assertEqual(response.json()["stored"], 1)
        shown = self.journal().json()["events"][0]
        self.assertEqual((shown["action"], shown["username"], shown["ip"]), ("new_module_event", "x?", None))

    def test_agent_cannot_imitate_news_about_operations(self):
        self.send(event("operation_executed"), event("protected_operation_bypass"))
        self.assertEqual(
            {e["action"] for e in self.journal().json()["events"]},
            {"agent.operation_executed", "agent.protected_operation_bypass"},
        )

    def test_access(self):
        self.send(event())
        self.send(event(), token=TOKENS["two"])
        self.assertEqual(self.send(event(), token="c" * 48).status_code, 401)
        self.assertEqual(self.journal().json()["pagination"]["total"], 2)
        limited = self.journal("limited").json()
        self.assertEqual([e["details"]["server"] for e in limited["events"]], ["one"])
        self.assertEqual(limited["pagination"]["total"], 1)
        self.assertEqual(self.journal("norole").status_code, 403)
        self.assertEqual(self.client.get("/api/v1/admin/events").status_code, 401)

    def test_pagination_newest_first(self):
        self.send(*(event(at=1_700_000_000 + i, n=i) for i in range(5)))
        body = self.journal(page=2, page_size=2, limit=2, offset=2).json()
        self.assertEqual([e["details"]["n"] for e in body["events"]], [2, 1])
        self.assertEqual(body["pagination"]["total_pages"], 3)

    def agent(self, user="boss", server="one", **changes):
        url = f"/api/v1/infrastructure/servers/{self.public_ids[server]}/agent"
        headers = {"Authorization": str(self.users[user])}
        return (
            self.client.post(url, json=changes, headers=headers) if changes else self.client.get(url, headers=headers)
        )

    def heartbeat(self, version=1, intervals=(5, 15), **modules):
        state = {
            "configuration_version": version,
            "interval_seconds": intervals[0],
            "security_scan_interval": intervals[1],
            "modules": [
                {"name": name.replace("__", "."), "title": name, "enabled": enabled}
                for name, enabled in modules.items()
            ],
        }
        response = self.client.post(
            "/api/v1/agents/heartbeat",
            json={"agent_version": "1.2.0", "state": state},
            headers={"Authorization": f"Bearer {TOKENS['one']}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json().get("configuration")

    def test_control_cycle(self):
        self.assertEqual(self.heartbeat(0, security=True, telemetry=True), {"version": 1})
        self.assertIsNone(self.heartbeat(1, security=True, telemetry=True))
        shown = self.agent().json()["agent"]
        self.assertEqual((shown["online"], shown["controllable"], shown["pending"]), (True, True, False))

        shown = self.agent(modules={"security": False}).json()["agent"]
        self.assertEqual(
            (shown["pending"], shown["modules"][0]["enabled"], shown["modules"][0]["pending"]), (True, False, True)
        )
        self.agent(interval_seconds=60)  # a second change before the agent answers
        self.assertEqual(
            self.heartbeat(1, security=True, telemetry=True),
            {"version": 3, "modules": {"security": False}, "interval_seconds": 60},
        )
        self.assertIsNone(self.heartbeat(3, (60, 15), security=False, telemetry=True))
        shown = self.agent().json()["agent"]
        self.assertEqual((shown["pending"], shown["interval_seconds"]), (False, 60))

        # A switch changed on the server itself is shown and not reverted.
        self.assertIsNone(self.heartbeat(3, (60, 15), security=True, telemetry=True))
        self.agent(modules={"telemetry": False})
        self.assertEqual(
            self.heartbeat(3, (60, 15), security=True, telemetry=True), {"version": 4, "modules": {"telemetry": False}}
        )

    def test_settings_survive_server_reinstall(self):
        self.heartbeat(1, (60, 30), security=False, telemetry=True)
        restored = {
            "version": 1,
            "modules": {"security": False, "telemetry": True},
            "interval_seconds": 60,
            "security_scan_interval": 30,
        }
        self.assertEqual(self.heartbeat(0, security=True, telemetry=True), restored)
        self.assertEqual(self.heartbeat(0, security=True, telemetry=True), restored)

    def test_control_is_checked_and_journaled(self):
        self.assertEqual(self.agent(modules={"security": False}).status_code, 409)
        self.assertFalse(self.agent().json()["agent"]["controllable"])
        self.heartbeat(1, security=True)
        self.assertEqual(self.agent("limited", modules={"security": False}).status_code, 403)
        self.assertFalse(self.agent("limited").json()["agent"]["can_manage"])
        self.assertEqual(self.agent("limited", server="two").status_code, 403)
        self.assertEqual(self.agent(modules={"typo": False}).status_code, 422)
        self.assertEqual(self.agent(modules={"security": "no"}).status_code, 422)
        self.assertEqual(self.agent(interval_seconds=1).status_code, 422)
        self.assertEqual(self.journal().json()["pagination"]["total"], 0)
        self.agent(modules={"security": False})
        entry = self.journal().json()["events"][0]
        self.assertEqual(
            (entry["action"], entry["username"], entry["level"], entry["details"]["changes"]),
            ("agent_settings_changed", "boss", "WARNING", {"modules": {"security": False}}),
        )

    def test_local_network_server(self):
        headers = {"Authorization": str(self.users["boss"])}

        def create(path, **body):
            response = self.client.post(f"/api/v1/infrastructure/{path}", json=body, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            return response.json()

        # The same requests the client sends for "add local server".
        center = create("data-centers", name="Local", code="local-network")["id"]
        network = create("networks", name="VM", zone_type="OTHER", network_scope="LOCAL", data_center_id=center)["id"]
        place = {"data_center_id": center, "network_zone_id": network}
        place["server_group_id"] = create("server-groups", name="G", **place)["id"]
        create(
            "servers",
            name="vm",
            management_url="ssh://192.168.56.10:22",
            public_ip="192.168.56.10",
            management_username="u",
            **place,
        )
        create("servers", name="vps", management_url="https://x", public_ip="8.8.8.8", management_username="u", **place)
        servers = {
            item["name"]: item
            for item in self.client.get("/api/v1/infrastructure/servers", headers=headers).json()["servers"]
        }
        self.assertEqual(
            [servers["vm"][key] for key in ("management_ip", "data_center_name", "network_name")],
            ["192.168.56.10", "Local", "VM"],
        )
        self.assertEqual(servers["one"]["network_name"], "Z")
        with self.connect() as conn:
            public = dict(
                conn.execute("SELECT name, host(public_ip) FROM servers WHERE name IN ('vm','vps')").fetchall()
            )
        self.assertEqual(public, {"vm": None, "vps": "8.8.8.8"})

    def test_agent_before_remote_control_still_works(self):
        response = self.client.post(
            "/api/v1/agents/heartbeat",
            json={"token": "agent-heartbeat", "hostname": "h"},
            headers={"Authorization": f"Bearer {TOKENS['one']}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("configuration", response.json())

    def test_agent_queue_reaches_the_journal(self):
        from sg_agent.core import storage
        from sg_agent.core.events import EventQueue

        central = mock.Mock()

        def call(path, payload):
            response = self.client.post(path, json=payload, headers={"Authorization": f"Bearer {TOKENS['one']}"})
            self.assertEqual(response.status_code, 200, response.text)
            return response.json()

        central.call.side_effect = call
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(storage, "STATE_DIRECTORY", Path(directory)):
            queue = EventQueue()
            queue.add("user_management", [("user_created", {"username": f"u{i}"}) for i in range(150)])
            queue.send(central)
            queue.send(central)
            self.assertEqual(queue.pending, [])
        self.assertEqual(self.journal().json()["pagination"]["total"], 150)


if __name__ == "__main__":
    unittest.main()
