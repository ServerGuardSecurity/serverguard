"""The eight roles against the real API and database (1.10.0).

Every test signs a person in with one role and access to a part of a small
enterprise, then tries what the role must do and what it must not, directly
through the API, the way a modified client would.

The enterprise: data center "Plant" with an IT and an OT network (a group and
a server in each), and data center "Other" with one server nobody below is
given access to.
"""

import uuid

from tests.central import CentralTest, switch_role

ROLES = ("super_admin", "infrastructure_admin", "security_admin", "ot_admin", "operator", "viewer", "auditor",
         "maintenance_support")


class RolesTest(CentralTest):
    def setUp(self):
        super().setUp()
        organization = self.main_organization()
        self.ids = {}
        self.public = {}
        with self.connect() as conn:
            def add(kind, sql, values):
                row = conn.execute(sql + " RETURNING id, public_id", values).fetchone()
                self.ids[kind], self.public[kind] = row[0], str(row[1])

            for site in ("plant", "other"):
                add(site, "INSERT INTO data_centers (organization_id, name) VALUES (%s,%s)", (organization, site))
            for zone, site, zone_type in (("it", "plant", "IT"), ("ot", "plant", "OT"), ("x", "other", "IT")):
                add(f"zone_{zone}", """INSERT INTO network_zones (organization_id, data_center_id, name, zone_type)
                    VALUES (%s,%s,%s,%s)""", (organization, self.ids[site], zone, zone_type))
                add(f"group_{zone}", """INSERT INTO server_groups (organization_id, data_center_id, network_zone_id, name)
                    VALUES (%s,%s,%s,%s)""", (organization, self.ids[site], self.ids[f"zone_{zone}"], zone))
                add(f"server_{zone}", """INSERT INTO servers (organization_id, data_center_id, network_zone_id,
                    server_group_id, name, management_ip) VALUES (%s,%s,%s,%s,%s,'10.0.0.1')""",
                    (organization, self.ids[site], self.ids[f"zone_{zone}"], self.ids[f"group_{zone}"], f"srv-{zone}"))
        self.boss = self.signed_in()["token"]

    # ------------------------------------------------------------------ help

    def person(self, name, role, *grants, expires=None):
        """A new administrator with one role and access to (kind, key) of self.ids. Returns a token."""
        with self.connect() as conn:
            self.users[name] = conn.execute(
                """INSERT INTO users (username, email, password_hash, is_active, status)
                   VALUES (%s,%s,%s,TRUE,'active') RETURNING id, public_id""",
                (name, name + "@example.com", self.hash),
            ).fetchone()
            switch_role(conn, self.users[name][0], role, expires)
            for kind, key in grants:
                conn.execute(
                    "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,%s,%s)",
                    (self.users[name][0], kind, None if kind == "global" else self.ids[key]),
                )
        return self.signed_in(name)["token"]

    def request(self, method, path, token, body=None):
        headers = {"Authorization": "Bearer " + token, "Idempotency-Key": uuid.uuid4().hex}
        return self.client.request(method, path, json=body, headers=headers)

    def code(self, answer):
        return answer.status_code, answer.json().get("code")

    def workspace(self, token):
        answer = self.get("/api/v1/auth/workspace", token)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def server(self, zone):
        return f"/api/v1/infrastructure/servers/{self.public['server_' + zone]}"

    def incident(self, token, zone="it", **values):
        body = {"title": "Login from an unknown network", "severity": "high", "server": self.public["server_" + zone],
                **values}
        return self.request("POST", "/api/v1/security/incidents", token, body)

    # ------------------------------------------------------------------ workspaces

    def test_every_role_opens_its_own_workspace(self):
        # Since 1.19.0 only Super Administrator and Viewer have a workspace of their
        # own; the retired roles (custom roles here) open the first section their
        # permissions allow, and nothing is hidden beyond the permissions.
        expected = {
            "super_admin": ("overview", {"access", "audit", "incidents", "operations"}, set()),
            "infrastructure_admin": ("overview", {"assets", "maintenance", "reports"}, {"audit", "access", "incidents"}),
            "security_admin": ("overview", {"incidents", "policies", "audit", "access"}, {"operations"}),
            "ot_admin": ("overview", {"assets", "maintenance"}, {"audit", "incidents", "network"}),
            "operator": ("overview", {"events", "maintenance"}, {"incidents", "audit", "access"}),
            "viewer": ("overview", {"assets", "map", "reports"}, {"maintenance", "incidents", "audit", "access"}),
            "auditor": ("overview", {"audit", "incidents", "access"}, {"operations"}),
            "maintenance_support": ("overview", {"maintenance", "events"}, {"incidents", "audit", "access"}),
        }
        for role, (home, present, absent) in expected.items():
            with self.subTest(role):
                token = self.boss if role == "super_admin" else self.person(
                    role, role, ("data_center", "plant"),
                    expires="1 day" if role == "maintenance_support" else None)
                if role == "maintenance_support":
                    with self.connect() as conn:  # support gets chosen servers only
                        conn.execute("DELETE FROM admin_access_grants WHERE user_id=%s", (self.users[role][0],))
                        conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, target_id)
                                        VALUES (%s,'server',%s)""", (self.users[role][0], self.ids["server_it"]))
                space = self.workspace(token)
                self.assertEqual(space["workspace"]["code"], role)
                self.assertEqual(space["workspace"]["home"], home)
                self.assertLessEqual(present, set(space["sections"]))
                self.assertFalse(absent & set(space["sections"]), absent & set(space["sections"]))
                self.assertEqual(space["read_only"], role in ("viewer", "auditor"))

    def test_permissions_differ_between_roles(self):
        with self.connect() as conn:
            matrix = {
                code: set(permissions)
                for code, permissions in conn.execute(
                    """SELECT r.code, ARRAY_AGG(p.code) FROM roles r JOIN role_permissions rp ON rp.role_id=r.id
                       JOIN permissions p ON p.id=rp.permission_id WHERE r.organization_id IS NULL GROUP BY r.code"""
                ).fetchall()
            }
        self.assertEqual(set(matrix), set(ROLES))
        self.assertEqual(len({frozenset(value) for value in matrix.values()}), 8)  # no two roles alike
        self.assertIn("security.incidents.close", matrix["security_admin"])
        self.assertNotIn("infrastructure.update", matrix["security_admin"])
        self.assertNotIn("security.incidents.update", matrix["auditor"])
        self.assertIn("audit.export", matrix["auditor"])
        for role in ROLES[1:]:
            self.assertFalse({"users.roles.manage", "users.block", "system.mail.manage"} & matrix[role], role)

    # ------------------------------------------------------------------ users and roles

    def test_super_admin_assigns_revokes_and_blocks(self):
        olga = self.signed_in("olga")["token"]
        self.confirm(self.boss)
        olga_id = str(self.users["olga"][1])
        assigned = self.request("POST", f"/api/v1/admin/administrators/{olga_id}/roles", self.boss,
                                {"role_code": "security_admin", "reason": "Shift of the SOC"})
        self.assertEqual(assigned.status_code, 200, assigned.text)
        self.assertIn("security.incidents.view", self.workspace(olga)["permissions"])
        twice = self.request("POST", f"/api/v1/admin/administrators/{olga_id}/roles", self.boss,
                             {"role_code": "security_admin", "reason": "again"})
        self.assertEqual(self.code(twice), (409, "already_assigned"))
        # Nobody is made a Super Administrator this way, and support needs an end.
        for body, code in (({"role_code": "super_admin", "reason": "x"}, "protected_operation_required"),
                           ({"role_code": "maintenance_support", "reason": "x"}, "expiry_required")):
            refused = self.request("POST", f"/api/v1/admin/administrators/{olga_id}/roles", self.boss, body)
            self.assertEqual(refused.json()["code"], code, refused.text)

        history = self.get(f"/api/v1/admin/administrators/{olga_id}/roles", self.boss).json()["assignments"]
        self.assertEqual({item["state"] for item in history}, {"active"})
        revoked = self.request("POST", f"/api/v1/admin/role-assignments/{assigned.json()['assignment']}/revoke",
                               self.boss, {"reason": "End of the shift"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        # At once: the next request has no incident permission any more.
        self.assertEqual(self.code(self.get("/api/v1/security/incidents", olga)), (403, "permission_denied"))
        history = self.get(f"/api/v1/admin/administrators/{olga_id}/roles", self.boss).json()["assignments"]
        self.assertIn("revoked", {item["state"] for item in history})
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action IN ('role.assign','role.revoke')"), 2)

        blocked = self.request("POST", f"/api/v1/admin/administrators/{olga_id}/block", self.boss, {"reason": "Left"})
        self.assertEqual(blocked.status_code, 200, blocked.text)
        self.assertEqual(self.get("/api/v1/auth/workspace", olga).status_code, 401)
        self.assertEqual(self.login("olga").status_code, 401)
        own = self.request("POST", f"/api/v1/admin/administrators/{self.users['boss'][1]}/block", self.boss,
                           {"reason": "x"})
        self.assertEqual(own.json()["code"], "own_account")
        self.assertEqual(self.request("POST", f"/api/v1/admin/administrators/{olga_id}/unblock", self.boss,
                                      {"reason": "Back"}).status_code, 200)
        self.assertEqual(self.login("olga").status_code, 200)

    def test_last_super_administrator_stays(self):
        """Two Super Administrators: one may block the other, nobody blocks themself."""
        with self.connect() as conn:
            conn.execute("UPDATE users SET is_super_admin=TRUE, super_admin_confirmed=TRUE WHERE username='olga'")
        olga = self.signed_in("olga")["token"]
        self.confirm(self.boss)
        self.assertEqual(self.request("POST", f"/api/v1/admin/administrators/{self.users['olga'][1]}/block",
                                      self.boss, {"reason": "x"}).status_code, 200)
        self.assertEqual(self.get("/api/v1/auth/workspace", olga).status_code, 401)
        own = self.request("POST", f"/api/v1/admin/administrators/{self.users['boss'][1]}/block", self.boss,
                           {"reason": "x"})
        self.assertEqual(self.code(own), (403, "own_account"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users WHERE is_super_admin AND status='active'"), 1)

    def test_others_cannot_manage_people(self):
        olga_id = str(self.users["olga"][1])
        for role in ROLES[1:]:
            with self.subTest(role):
                token = self.person(role, role, ("global", None), expires="1 day" if role == "maintenance_support" else None)
                self.confirm(token)
                for path, body in ((f"/api/v1/admin/administrators/{olga_id}/roles", {"role_code": "viewer", "reason": "x"}),
                                   (f"/api/v1/admin/administrators/{olga_id}/block", {"reason": "x"})):
                    answer = self.request("POST", path, token, body)
                    self.assertIn(answer.status_code, (403,), (path, answer.text))
                listed = self.get("/api/v1/admin/users", token).status_code
                self.assertEqual(listed, 200 if role in ("security_admin", "auditor") else 403)

    def test_assignments_cannot_be_rewritten(self):
        with self.connect_app() as conn:
            for statement in ("DELETE FROM user_roles",
                              "UPDATE user_roles SET expires_at=NULL",
                              "UPDATE user_roles SET revoked_at=NULL"):
                with self.subTest(statement), self.assertRaises(Exception):
                    with conn.transaction():
                        conn.execute(statement)

    # ------------------------------------------------------------------ IT and OT

    def test_infrastructure_admin_works_in_it_only(self):
        token = self.person("infra", "infrastructure_admin", ("data_center", "plant"))
        self.assertEqual(self.request("PATCH", self.server("it"), token, {"description": "Rack 4"}).status_code, 200)
        # OT servers are not even shown to the IT administrator.
        self.assertEqual(self.request("PATCH", self.server("ot"), token, {"description": "x"}).status_code, 404)
        self.assertEqual(self.request("PATCH", self.server("x"), token, {"description": "x"}).status_code, 404)
        network = {"organization_id": self.main_organization(), "data_center_id": self.ids["plant"], "name": "N"}
        self.assertEqual(self.request("POST", "/api/v1/infrastructure/networks", token,
                                      {**network, "zone_type": "IT"}).status_code, 200)
        self.assertEqual(self.request("POST", "/api/v1/infrastructure/networks", token,
                                      {**network, "zone_type": "OT"}).status_code, 403)
        changed = self.scalar("SELECT details->'changes'->'description' FROM audit_logs WHERE action='server.update'")
        self.assertEqual(changed, [None, "Rack 4"])

    def test_ot_admin_sees_and_changes_ot_only(self):
        token = self.person("ot", "ot_admin", ("data_center", "plant"))
        names = {server["name"] for server in self.get("/api/v1/infrastructure/servers", token).json()["servers"]}
        self.assertEqual(names, {"srv-ot"})
        self.assertEqual(self.request("PATCH", self.server("ot"), token, {"criticality": "critical"}).status_code, 200)
        self.assertEqual(self.request("PATCH", self.server("it"), token, {"criticality": "low"}).status_code, 404)
        self.assertEqual(self.request("PATCH", f"/api/v1/infrastructure/data-centers/{self.public['plant']}", token,
                                      {"name": "Renamed"}).status_code, 403)
        report = self.get("/api/v1/reports/infrastructure", token).json()
        self.assertEqual(report["totals"]["servers"], 1)

    def test_two_roles_do_not_add_up_to_more(self):
        """OT administration and viewing: IT servers are seen, but changed still only in OT."""
        token = self.person("both", "ot_admin", ("data_center", "plant"))
        with self.connect() as conn:
            conn.execute("""INSERT INTO user_roles (user_id, role_id, reason) SELECT %s, id, 'test' FROM roles
                            WHERE code='viewer'""", (self.users["both"][0],))
        names = {server["name"] for server in self.get("/api/v1/infrastructure/servers", token).json()["servers"]}
        self.assertEqual(names, {"srv-it", "srv-ot"})
        self.assertEqual(self.request("PATCH", self.server("it"), token, {"description": "x"}).status_code, 403)
        self.assertEqual(self.request("PATCH", self.server("ot"), token, {"description": "x"}).status_code, 200)

    # ------------------------------------------------------------------ security work

    def test_security_admin_works_an_incident_to_its_end(self):
        token = self.person("sec", "security_admin", ("data_center", "plant"))
        created = self.incident(token)
        self.assertEqual(created.status_code, 200, created.text)
        path = f"/api/v1/security/incidents/{created.json()['incident']['public_id']}"
        sec_id = str(self.users["sec"][1])
        for body, where in (({"assignee": sec_id}, "/assign"), ({"body": "Checked auth.log"}, "/comments")):
            self.assertEqual(self.request("POST", path + where, token, body).status_code, 200, where)
        self.assertEqual(self.request("PATCH", path, token, {"investigation": "Password guessed"}).status_code, 200)
        jump = self.request("POST", path + "/status", token, {"status": "closed"})
        self.assertEqual(self.code(jump), (409, "invalid_transition"))
        for status in ("analyzing", "remediation", "resolved"):
            self.assertEqual(self.request("POST", path + "/status", token, {"status": status}).status_code, 200, status)
        without = self.request("POST", path + "/status", token, {"status": "closed"})
        self.assertEqual(self.code(without), (422, "resolution_required"))
        closed = self.request("POST", path + "/status", token, {"status": "closed", "resolution": "Password changed"})
        self.assertEqual(closed.status_code, 200, closed.text)
        self.assertEqual(self.code(self.request("PATCH", path, token, {"title": "Changed later"})), (409, "incident_closed"))
        shown = self.get(path, token).json()
        self.assertEqual(shown["incident"]["status"], "closed")
        self.assertGreaterEqual(len(shown["history"]), 8)
        with self.connect_app() as conn, self.assertRaises(Exception):  # history stays, even for the API
            conn.execute("DELETE FROM security_incident_events")
        # No infrastructure work through the back door.
        self.assertEqual(self.request("PATCH", self.server("it"), token, {"description": "x"}).status_code, 403)
        self.assertEqual(self.request("POST", f"{self.server('it')}/enrollment", token).status_code, 403)

    def test_incidents_of_other_places_stay_unknown(self):
        foreign = self.incident(self.boss, zone="x").json()["incident"]["public_id"]
        token = self.person("sec", "security_admin", ("data_center", "plant"))
        self.assertEqual(self.get(f"/api/v1/security/incidents/{foreign}", token).status_code, 404)
        listed = self.get("/api/v1/security/incidents", token).json()["incidents"]
        self.assertEqual(listed, [])
        self.assertEqual(self.incident(token, zone="x").status_code, 403)

    def test_policies_and_their_versions(self):
        token = self.person("sec", "security_admin", ("data_center", "plant"))
        body = {"name": "Only SSH", "kind": "allowed_ports", "scope": "data_center", "target": self.public["plant"],
                "rules": {"allowed": [{"protocol": "tcp", "port": 22}]}}
        created = self.request("POST", "/api/v1/security/policies", token, body)
        self.assertEqual(created.status_code, 200, created.text)
        path = f"/api/v1/security/policies/{created.json()['policy']['public_id']}"
        self.assertEqual(self.request("PATCH", path, token, {"enabled": False, "reason": "Maintenance window"})
                         .json()["version"], 2)
        self.assertEqual(len(self.get(path, token).json()["versions"]), 2)
        self.assertEqual(self.request("POST", "/api/v1/security/policies", token,
                                      {**body, "target": self.public["other"]}).status_code, 403)
        auditor = self.person("aud", "auditor", ("global", None))
        self.assertEqual(self.get(path, auditor).status_code, 200)
        self.assertEqual(self.request("PATCH", path, auditor, {"enabled": True, "reason": "x"}).status_code, 403)

    # ------------------------------------------------------------------ operator, viewer, auditor

    def test_operator_asks_but_does_not_build(self):
        token = self.person("op", "operator", ("data_center", "plant"))
        asked = self.request("POST", "/api/v1/maintenance/tasks", token,
                             {"title": "Disk almost full", "server": self.public["server_it"], "priority": "high"})
        self.assertEqual(asked.status_code, 200, asked.text)
        self.assertEqual(self.incident(token).status_code, 403)
        for method, path, body in (
            ("POST", "/api/v1/infrastructure/server-groups",
             {"organization_id": self.main_organization(), "data_center_id": self.ids["plant"],
              "network_zone_id": self.ids["zone_it"], "name": "G"}),
            ("PATCH", self.server("it"), {"name": "renamed"}),
            ("DELETE", self.server("it"), None),
        ):
            with self.subTest(path):
                self.assertEqual(self.request(method, path, token, body).status_code, 403)

    def test_viewer_changes_nothing_through_any_route(self):
        token = self.person("view", "viewer", ("data_center", "plant"))
        self.assertEqual(self.get("/api/v1/infrastructure/servers", token).status_code, 200)
        for method, path, body in (
            ("POST", "/api/v1/security/incidents", {"title": "x" * 5, "server": self.public["server_it"]}),
            ("POST", "/api/v1/maintenance/tasks", {"title": "x" * 5, "server": self.public["server_it"]}),
            ("PATCH", self.server("it"), {"name": "x"}),
            ("POST", "/api/v1/security/policies", {}),
        ):
            with self.subTest(path):
                self.assertEqual(self.code(self.request(method, path, token, body)), (403, "not_permitted"))
        for path in ("/api/v1/audit/logs", "/api/v1/security/incidents", "/api/v1/admin/users"):
            self.assertEqual(self.get(path, token).status_code, 403, path)

    def test_auditor_reads_and_exports_but_changes_nothing(self):
        self.request("PATCH", self.server("it"), self.boss, {"description": "Changed by the boss"})
        self.get("/api/v1/security/incidents", self.person("op", "operator"))  # a refusal, recorded
        token = self.person("aud", "auditor", ("global", None))
        log = self.get("/api/v1/audit/logs?action=server.update", token).json()
        self.assertEqual([record["user"] for record in log["records"]], ["boss"])
        self.assertEqual(log["records"][0]["roles"], ["super_admin"])
        self.assertTrue(log["records"][0]["request_id"])
        denied = self.get("/api/v1/audit/logs?result=denied&user=op", token).json()["records"]
        self.assertEqual(denied[0]["reason"], "permission_denied")
        self.assertEqual(denied[0]["permission"], "security.incidents.view")
        history = self.get(f"/api/v1/audit/history/server/{self.public['server_it']}", token).json()["records"]
        self.assertEqual(history[0]["action"], "server.update")
        exported = self.client.get("/api/v1/audit/logs/export", headers={"Authorization": "Bearer " + token})
        self.assertEqual(exported.status_code, 200)
        self.assertIn("server.update", exported.text)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='audit.export'"), 1)
        incident = self.incident(self.boss).json()["incident"]["public_id"]
        for method, path, body in (
            ("POST", f"/api/v1/security/incidents/{incident}/status", {"status": "analyzing"}),
            ("PATCH", self.server("it"), {"name": "x"}),
        ):
            self.assertEqual(self.request(method, path, token, body).status_code, 403, path)

    # ------------------------------------------------------------------ temporary support

    def test_support_works_until_its_time_ends(self):
        token = self.person("sup", "maintenance_support", ("server", "server_it"), expires="2 hours")
        space = self.workspace(token)
        self.assertGreater(space["roles"][0]["seconds_left"], 3600)
        task = self.request("POST", "/api/v1/maintenance/tasks", self.boss,
                            {"title": "Replace the certificate", "server": self.public["server_it"],
                             "assignee": str(self.users["sup"][1])})
        self.assertEqual(task.status_code, 200, task.text)
        path = f"/api/v1/maintenance/tasks/{task.json()['task']['public_id']}"
        self.assertEqual(self.request("POST", path + "/start", token).status_code, 200)
        self.assertEqual(self.request("POST", path + "/complete", token, {"report": "Renewed, nginx reloaded"})
                         .status_code, 200)
        # The other server is not theirs, and nothing structural is.
        self.assertEqual(self.get(self.server("ot") + "/agent", token).status_code, 403)
        self.assertEqual(self.incident(token).status_code, 403)

        with self.connect() as conn:  # the time is over
            switch_role(conn, self.users["sup"][0], "maintenance_support", "-1 minute")
        self.assertEqual(self.code(self.get("/api/v1/maintenance/tasks", token)), (403, "role_expired"))
        self.assertEqual(self.workspace(token)["no_role_reason"], "role_expired")
        again = self.request("POST", "/api/v1/maintenance/tasks", self.boss,
                             {"title": "More work", "server": self.public["server_it"],
                              "assignee": str(self.users["sup"][1])})
        self.assertEqual(self.code(again), (422, "assignee_not_permitted"))

    def test_support_never_without_an_end(self):
        with self.connect() as conn, self.assertRaises(Exception) as caught:
            conn.execute("""INSERT INTO user_roles (user_id, role_id) SELECT %s, id FROM roles
                            WHERE code='maintenance_support'""", (self.users["olga"][0],))
        self.assertEqual(caught.exception.diag.message_primary, "expiry_required")
        with self.connect() as conn, self.assertRaises(Exception):
            conn.execute("""INSERT INTO user_roles (user_id, role_id, expires_at) SELECT %s, id, NOW() + INTERVAL '90 days'
                            FROM roles WHERE code='maintenance_support'""", (self.users["olga"][0],))
        self.confirm(self.boss)
        invitation = {"first_name": "S", "last_name": "P", "username": "support1", "email": "s@example.com",
                      "role_code": "maintenance_support",
                      "access_grants": [{"scope": "server", "target_id": self.public["server_it"]}]}
        answer = self.request("POST", "/api/v1/admin/invitations", self.boss, invitation)
        self.assertEqual(self.code(answer), (422, "expiry_required"))

    def test_role_not_yet_started(self):
        token = self.person("later", "operator", ("data_center", "plant"))
        with self.connect() as conn:
            switch_role(conn, self.users["later"][0], "operator", starts="1 day")
        self.assertEqual(self.code(self.get("/api/v1/infrastructure/servers", token)), (403, "role_not_started"))

