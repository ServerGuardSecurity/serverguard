"""Agent management of stage 8: restart with agents.restart, update with agents.update."""

import pytest

from tests.test_access_api import AccessTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]

STATE = {"configuration_version": 1, "modules": [{"name": "telemetry", "enabled": True}],
         "interval_seconds": 30, "security_scan_interval": 60}


class AgentManagementTest(AccessTestBase):
    def setUp(self):
        super().setUp()
        with self.connect() as conn:
            for key in ("server_it", "server_ot"):
                conn.execute(
                    """INSERT INTO server_agents (server_id, agent_status, configuration_version, metadata)
                       VALUES (%s, 'active', 1, jsonb_build_object('state', %s::jsonb))""",
                    (self.ids[key], __import__("json").dumps(STATE)),
                )

    def changes(self, key):
        return self.scalar("SELECT metadata->'changes' FROM server_agents WHERE server_id=%s", self.ids[key])

    def test_operator_restarts_without_configuring(self):
        token = self.person("oleg", "operator", ("data_center", "plant"))
        answer = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/restart", token)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.changes("server_it"), {"restart": True})
        configure = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent", token,
                                 {"interval_seconds": 10})
        self.assertEqual(configure.status_code, 403)  # agents.configure is not the Operator's
        agent = self.get(f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent", token).json()["agent"]
        self.assertEqual((agent["can_restart"], agent["can_manage"], agent["can_update"]), (True, False, False))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='agent.restart'"), 1)

    def test_restart_stays_in_the_access_and_the_domain(self):
        it_admin = self.person("ivan", "infrastructure_admin", ("data_center", "plant"))
        own = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/restart", it_admin)
        self.assertEqual(own.status_code, 200, own.text)
        ot = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_ot']}/agent/restart", it_admin)
        self.assertIn(ot.status_code, (403, 404))
        viewer = self.person("vera", "viewer", ("data_center", "plant"))
        self.assertEqual(self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/restart",
                                      viewer).status_code, 403)
        self.assertIsNone(self.changes("server_ot"))

    def test_update_needs_its_own_permission_and_the_password(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        self.confirm(operator)
        refused = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/update", operator)
        self.assertEqual(refused.status_code, 403)  # agents.update is dangerous: no system role has it
        self.custom_role("agent_updater", ["infrastructure.view", "agents.view", "agents.update"])
        self.person("uma", None, ("network_zone", "zone_it"))
        self.request("POST", f"/api/v1/admin/administrators/{self.users['uma'][1]}/roles", self.boss,
                     {"role_code": "agent_updater", "reason": "updates"})
        uma = self.signed_in("uma")["token"]
        unconfirmed = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/update", uma)
        self.assertEqual(unconfirmed.json()["code"], "confirmation_required")
        self.confirm(uma)
        answer = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_it']}/agent/update", uma)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertGreater(len(answer.json()["enrollment_token"]), 30)
        outside = self.request("POST", f"/api/v1/infrastructure/servers/{self.public['server_ot']}/agent/update", uma)
        self.assertIn(outside.status_code, (403, 404))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='agent.update'"), 1)
