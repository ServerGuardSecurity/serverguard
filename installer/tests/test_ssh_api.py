"""SSH sessions of 1.14.0 against the real API and database: who may open one,
root needs more, the heartbeat ends a session whose access ended or that was
terminated, and the journal is history."""

import psycopg
import pytest

from tests.test_access_api import AccessTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]


class SshApiTest(AccessTestBase):
    def setUp(self):
        super().setUp()  # its TRUNCATE of the servers cascades to ssh_sessions
        self.custom_role("ssh_operator", ["infrastructure.view", "ssh.connect", "ssh.sessions.view"])
        self.custom_role("ssh_root", ["infrastructure.view", "ssh.connect", "ssh.connect.privileged"])
        self.custom_role("ssh_lead", ["infrastructure.view", "ssh.sessions.view", "ssh.sessions.terminate"])

    def with_role(self, name, role, *grants):
        self.person(name, None, *grants)
        answer = self.request("POST", f"/api/v1/admin/administrators/{self.users[name][1]}/roles", self.boss,
                              {"role_code": role, "reason": "test"})
        self.assertEqual(answer.status_code, 200, answer.text)
        return self.signed_in(name)["token"]

    def start(self, token, server="server_it", user="deploy"):
        return self.request("POST", "/api/v1/ssh/sessions", token, {"server": self.public[server], "login_user": user})

    def beat(self, token, session):
        return self.request("POST", f"/api/v1/ssh/sessions/{session}/heartbeat", token).json()

    def test_a_session_inside_the_access(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        answer = self.start(token)
        self.assertEqual(answer.status_code, 200, answer.text)
        session = answer.json()["session"]
        self.assertEqual((session["host"], session["port"], session["login_user"], session["route"]),
                         ("10.0.0.1", 22, "deploy", "direct"))
        self.assertNotIn("password", answer.text)
        self.assertEqual(self.beat(token, session["id"])["continue"], True)
        ended = self.request("POST", f"/api/v1/ssh/sessions/{session['id']}/end", token,
                             {"reason": "closed", "bytes_in": 10, "bytes_out": 20})
        self.assertEqual(ended.status_code, 200, ended.text)
        self.assertEqual(self.beat(token, session["id"]), {"success": True, "continue": False, "reason": "ended"})
        actions = self.scalar("SELECT array_agg(action ORDER BY id) FROM audit_logs WHERE action LIKE 'ssh.%%'")
        self.assertEqual(actions, ["ssh.session.start", "ssh.session.end"])

    def test_refusals(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        self.assertEqual(self.start(operator).json()["code"], "permission_denied")  # no SSH in system roles
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        self.assertEqual(self.start(token, "server_x").status_code, 404)  # not in the access
        self.assertEqual(self.start(token, user="root").json()["code"], "permission_denied")  # root needs more
        bad = self.start(token, user="root; rm -rf /")
        self.assertEqual(bad.status_code, 422)
        root = self.with_role("rita", "ssh_root", ("server", "server_it"))
        self.assertEqual(self.start(root, user="root").status_code, 200)

    def test_heartbeat_ends_a_session_whose_access_ended(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        session = self.start(token).json()["session"]["id"]
        denied = self.bind("sam", scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(denied.status_code, 200, denied.text)
        self.assertEqual(self.beat(token, session)["reason"], "access_ended")
        other = self.signed_in("olga")["token"]  # somebody else's session: unknown
        self.assertEqual(self.request("POST", f"/api/v1/ssh/sessions/{session}/heartbeat", other).status_code, 404)

    def test_terminate_and_journal(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        session = self.start(token).json()["session"]["id"]
        lead = self.with_role("lena", "ssh_lead", ("data_center", "plant"))
        self.confirm(lead)
        journal = self.get("/api/v1/ssh/sessions?active=true", lead).json()["sessions"]
        self.assertEqual([(s["administrator"], s["state"], s["can_terminate"]) for s in journal],
                         [("sam", "active", True)])
        outsider = self.with_role("otto", "ssh_lead", ("data_center", "other"))
        self.assertEqual(self.get("/api/v1/ssh/sessions", outsider).json()["sessions"], [])
        self.assertEqual(self.request("POST", f"/api/v1/ssh/sessions/{session}/terminate", outsider,
                                      {"reason": "x"}).status_code, 404)
        done = self.request("POST", f"/api/v1/ssh/sessions/{session}/terminate", lead, {"reason": "incident"})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual(self.beat(token, session)["reason"], "terminated")
        again = self.request("POST", f"/api/v1/ssh/sessions/{session}/terminate", lead, {"reason": "incident"})
        self.assertEqual(again.json()["code"], "already_ended")

    def test_the_journal_is_history(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        self.start(token)
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("DELETE FROM ssh_sessions")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("UPDATE ssh_sessions SET login_user='other'")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("TRUNCATE ssh_sessions")
