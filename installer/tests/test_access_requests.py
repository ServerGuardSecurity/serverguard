"""Stage 11: a second administrator approves dangerous operations, temporary
access on request, and who has access to an object."""

from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from tests.test_ssh_bastions import SshCaTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]


class SecondPersonTest(SshCaTestBase):
    def setUp(self):
        super().setUp()
        self.custom_role("rebooter", ["infrastructure.view", "servers.reboot", "servers.operations.view"])
        self.ada = self.with_role("ada", "rebooter", ("network_zone", "zone_it"))
        self.ben = self.with_role("ben", "rebooter", ("network_zone", "zone_it"))
        for token in (self.ada, self.ben):
            self.confirm(token)

    def reboot(self, token):
        return self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", token,
                            {"operation": "reboot", "login_user": "root"}).json()["run"]

    def decide(self, token, run, verdict="approve"):
        return self.request("POST", f"/api/v1/operation-runs/{run['id']}/{verdict}", token, {"reason": "planned window"})

    def test_a_second_administrator_approves(self):
        run = self.reboot(self.ada)
        self.assertEqual(run["status"], "pending_approval")
        self.assertEqual(self.decide(self.ada, run).json()["code"], "own_run")
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        self.confirm(operator)
        self.assertEqual(self.decide(operator, run).json()["code"], "permission_denied")
        fresh_ben = self.signed_in("ben")["token"]  # no password entered yet in this session
        self.assertEqual(self.decide(fresh_ben, run).json()["code"], "confirmation_required")
        approved = self.decide(self.ben, run)
        self.assertEqual(approved.json()["status"], "authorized", approved.text)
        self.assertEqual(self.decide(self.ben, run).json()["code"], "already_decided")
        runs = self.get("/api/v1/operation-runs", self.ada).json()["runs"]
        self.assertEqual(runs[0]["approved_by"], "ben")
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        line = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        certificate = self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", self.ada,
                                   {"public_key": line})
        self.assertEqual(certificate.status_code, 200, certificate.text)

    def test_a_rejected_run_never_starts(self):
        run = self.reboot(self.ada)
        self.assertEqual(self.decide(self.ben, run, "reject").json()["status"], "rejected")
        self.assertEqual(self.decide(self.ben, run).json()["code"], "already_decided")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("UPDATE server_operation_runs SET status='authorized'")


class AccessRequestTest(SshCaTestBase):
    def setUp(self):
        super().setUp()
        self.custom_role("approver", ["infrastructure.view", "agents.view", "agents.enroll", "access.requests.approve", "access.requests.create",
                                      "security.events.view", "reports.infrastructure.view", "users.view",
                                      # what a Viewer has since 1.19.0: whoever approves must have it too
                                      "security.ports.view", "ssh.sessions.view", "servers.operations.view"])
        self.lead = self.with_role("lena", "approver", ("data_center", "plant"))
        self.confirm(self.lead)
        self.oleg = self.person("oleg", "operator", ("server", "server_it"))

    def ask(self, token, scope="server", key="server_ot", role="viewer", days=3, **more):
        return self.request("POST", "/api/v1/access/requests", token, {
            "role_code": role, "scope_type": scope, "target_id": self.public[key], "reason": "night shift",
            "expires_at": (datetime.now(UTC) + timedelta(days=days)).isoformat(), **more})

    def test_temporary_access_is_asked_for_and_given(self):
        self.assertEqual(self.check(self.oleg, "agents.view", "server_ot")[0], 404)
        asked = self.ask(self.oleg, scope="network_zone", key="zone_ot")
        self.assertEqual(asked.status_code, 404)  # one asks only for what one can see
        asked = self.ask(self.oleg, key="server_it", role="viewer")
        self.assertEqual(asked.status_code, 200, asked.text)
        request = asked.json()["request"]
        self.assertEqual(self.ask(self.oleg, key="server_it", days=40).json()["code"], "invalid_period")
        mine = self.get("/api/v1/access/requests", self.oleg).json()["requests"]
        self.assertEqual([(r["status"], r["can_decide"]) for r in mine], [("pending", False)])
        theirs = self.get("/api/v1/access/requests", self.lead).json()["requests"]
        self.assertTrue(theirs[0]["can_decide"])
        approved = self.request("POST", f"/api/v1/access/requests/{request}/approve", self.lead, {"reason": "ok"})
        self.assertEqual(approved.json()["status"], "approved", approved.text)
        oleg = self.signed_in("oleg")["token"]
        roles = {r["code"]: r for r in self.get("/api/v1/auth/workspace", oleg).json()["roles"]}
        self.assertIsNotNone(roles["viewer"]["expires_at"])  # the role ends by itself
        again = self.request("POST", f"/api/v1/access/requests/{request}/approve", self.lead, {"reason": "ok"})
        self.assertEqual(again.json()["code"], "already_decided")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("DELETE FROM access_requests")

    def test_nobody_decides_their_own_or_gives_more_than_they_have(self):
        own = self.ask(self.lead, key="server_it").json()["request"]
        self.assertEqual(self.request("POST", f"/api/v1/access/requests/{own}/approve", self.lead,
                                      {"reason": "x"}).json()["code"], "own_request")
        stronger = self.ask(self.oleg, key="server_it", role="infrastructure_admin").json()["request"]
        refused = self.request("POST", f"/api/v1/access/requests/{stronger}/approve", self.lead, {"reason": "x"})
        self.assertEqual(refused.json()["code"], "delegation_denied")
        rejected = self.request("POST", f"/api/v1/access/requests/{stronger}/reject", self.lead, {"reason": "no"})
        self.assertEqual(rejected.json()["status"], "rejected")
        cancel = self.ask(self.oleg, key="server_it").json()["request"]
        self.assertEqual(self.request("POST", f"/api/v1/access/requests/{cancel}/cancel", self.oleg).json()["status"],
                         "cancelled")

    def test_who_has_access(self):
        answer = self.request("GET", "/api/v1/access/who", self.boss, permission="agents.enroll", scope_type="server",
                              target_id=self.public["server_it"])
        self.assertEqual(answer.status_code, 200, answer.text)
        names = {a["administrator"]["username"]: a for a in answer.json()["administrators"]}
        self.assertIn("oleg", names)
        self.assertIn("lena", names)
        self.assertIn("boss", names)
        self.assertEqual(names["oleg"]["role"], "operator")
        self.assertNotIn("olga", names)  # infrastructure_admin without access grants
