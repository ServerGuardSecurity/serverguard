"""Invitations of 1.13.0: several roles with their own access, exceptions, and
administrators who invite without being Super Administrators (decision В3)."""

import pytest

from tests.test_access_api import AccessTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]


class InvitationTest(AccessTestBase):
    def invite(self, token, username, role, grants, **more):
        body = {"first_name": "New", "last_name": "Person", "username": username, "email": f"{username}@example.com",
                "role_code": role, "role_reason": "test", "expires_in_minutes": 15,
                "access_grants": [{"scope": kind, "target_id": self.public[key]} for kind, key in grants], **more}
        return self.request("POST", "/api/v1/admin/invitations", token, body)

    def sign_in_invited(self, answer):
        username = answer.json()["administrator"]["username"]
        with self.connect() as conn:
            conn.execute("UPDATE users SET must_change_password=FALSE WHERE username=%s", (username,))
        return self.login(username, password=answer.json()["temporary_password"]).json()["token"]

    def test_two_roles_each_with_its_own_access_and_an_exception(self):
        answer = self.invite(
            self.boss, "duo", "operator", [("data_center", "plant")],
            additional_roles=[{"role_code": "viewer", "reason": "watch the other site",
                               "access_grants": [{"scope": "data_center", "target_id": self.public["other"]}]}],
            denies=[{"scope": "server", "target_id": self.public["server_ot"], "role_code": "operator",
                     "permissions": ["agents.enroll"]}],
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(answer.json()["administrator"]["roles"], ["operator", "viewer"])
        token = self.sign_in_invited(answer)
        self.assertEqual(self.check(token, "agents.enroll", "server_it"), (200, "allowed"))
        self.assertEqual(self.check(token, "agents.enroll", "server_ot"), (200, "scope_denied"))  # the exception
        self.assertEqual(self.check(token, "agents.view", "server_x"), (200, "allowed"))  # as a Viewer
        self.assertEqual(self.check(token, "agents.enroll", "server_x"), (200, "scope_denied"))  # not as Operator

    def test_a_role_with_a_time_limit_needs_an_end(self):
        answer = self.invite(self.boss, "temp", "viewer", [("data_center", "plant")],
                             additional_roles=[{"role_code": "maintenance_support", "access_grants": [
                                 {"scope": "server", "target_id": self.public["server_it"]}]}])
        self.assertEqual(answer.json()["code"], "expiry_required")

    def test_an_exception_for_a_role_that_is_not_given(self):
        answer = self.invite(self.boss, "oops", "viewer", [("data_center", "plant")],
                             denies=[{"scope": "server", "target_id": self.public["server_it"], "role_code": "operator"}])
        self.assertEqual(answer.json()["code"], "invalid_binding")

    def test_an_inviter_gives_no_more_than_they_have(self):
        # Everything a Viewer of 1.19.0 has, so the lead may give it (decision В3).
        self.custom_role("team_lead", ["users.invite", "infrastructure.view", "agents.view", "agents.enroll",
                                       "security.events.view", "reports.infrastructure.view", "security.ports.view",
                                       "ssh.sessions.view", "servers.operations.view"])
        self.person("lena", None, ("data_center", "plant"))
        self.request("POST", f"/api/v1/admin/administrators/{self.users['lena'][1]}/roles", self.boss,
                     {"role_code": "team_lead", "reason": "lead"})
        lead = self.signed_in("lena")["token"]
        self.confirm(lead)
        mine = self.invite(lead, "junior", "viewer", [("network_zone", "zone_it")])
        self.assertEqual(mine.status_code, 200, mine.text)
        wider = self.invite(lead, "junior2", "viewer", [("data_center", "other")])
        self.assertEqual(wider.json()["code"], "delegation_denied")
        stronger = self.invite(lead, "junior3", "operator", [("network_zone", "zone_it")])
        self.assertEqual(stronger.json()["code"], "delegation_denied")  # connection details, maintenance
        olga = self.signed_in("olga")["token"]
        self.confirm(olga)
        nobody = self.invite(olga, "junior4", "viewer", [("network_zone", "zone_it")])
        self.assertEqual(nobody.status_code, 403)

    def test_one_role_keeps_the_access_of_1_12_0(self):
        answer = self.invite(self.boss, "plain", "viewer", [("data_center", "plant")])
        self.assertEqual(answer.status_code, 200, answer.text)
        row = self.scalar("""SELECT ARRAY[user_role_id IS NULL, effect = 'allow'] FROM admin_access_grants g
                             JOIN users u ON u.id=g.user_id WHERE u.username='plain'""")
        self.assertEqual(row, [True, True])
