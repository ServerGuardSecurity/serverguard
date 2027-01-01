"""1.19.0: two built-in roles, against the real API and database.

Super Administrator (users.is_super_admin) and Viewer are the only built-in
roles; the other six are archived. A Viewer sees the servers of its bindings
(allow and deny), their events, monitoring and security state, and changes
nothing; it never gets connection data. Every check goes through the API, the
way a modified client would. The numbers are the points of the security check
of docs/roles-simplification.md.
"""

import uuid

from tests.central import CentralTest

SERVERS = "/api/v1/infrastructure/servers"
VIEWER = "/api/v1/viewer"


class TwoRolesTest(CentralTest):
    RETIRED_ROLES_AS_CUSTOM = False  # the real state of 1.19.0

    def setUp(self):
        super().setUp()
        organization = self.main_organization()
        self.ids, self.public = {}, {}
        with self.connect() as conn:
            center = conn.execute("INSERT INTO data_centers (organization_id, name) VALUES (%s,'Plant') RETURNING id",
                                  (organization,)).fetchone()[0]
            zone = conn.execute("""INSERT INTO network_zones (organization_id, data_center_id, name)
                                   VALUES (%s,%s,'Office') RETURNING id""", (organization, center)).fetchone()[0]
            for name in ("mine", "foreign"):
                row = conn.execute(
                    """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name, management_ip,
                                            public_ip, management_port, management_username, management_url)
                       VALUES (%s,%s,%s,%s,'10.9.8.7','198.51.100.7',2222,'rootuser','ssh://secret.example')
                       RETURNING id, public_id""", (organization, center, zone, name)).fetchone()
                self.ids[name], self.public[name] = row[0], str(row[1])
                agent = conn.execute(
                    """INSERT INTO server_agents (server_id, agent_status, agent_version, last_heartbeat_at,
                                                  agent_token_hash)
                       VALUES (%s,'active','1.7.0',NOW(),%s) RETURNING id""",
                    (row[0], uuid.uuid4().hex)).fetchone()[0]
                conn.execute(
                    """INSERT INTO server_telemetry_history (server_id, agent_id, collected_at, telemetry)
                       VALUES (%s,%s,NOW() - INTERVAL '5 minutes',
                               '{"memory": {"total_bytes": 100, "used_bytes": 40},
                                 "storage": {"total_bytes": 200, "used_bytes": 50}}')""", (row[0], agent))
                conn.execute(
                    """INSERT INTO security_events (server_id, event_type, severity, source, title)
                       VALUES (%s,'ssh_key_added','high','agent',%s)""", (row[0], f"key on {name}"))
            conn.execute("""INSERT INTO security_events (server_id, event_type, severity, source, title)
                            VALUES (NULL,'central_started','info','central','central')""")
            # Olga is a Viewer (setUp of CentralTest) with access to "mine" only.
            assignment = conn.execute("SELECT id FROM user_roles WHERE user_id=%s AND revoked_at IS NULL",
                                      (self.users["olga"][0],)).fetchone()[0]
            conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, target_id, user_role_id)
                            VALUES (%s,'server',%s,%s)""", (self.users["olga"][0], self.ids["mine"], assignment))
        self.boss = self.signed_in()["token"]
        self.viewer = self.signed_in("olga")["token"]

    def code(self, answer):
        return answer.status_code, answer.json().get("code")

    # ------------------------------------------------------------------ the roles

    def test_only_two_built_in_roles(self):
        answer = self.get("/api/v1/admin/roles", self.boss)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual({role["code"] for role in answer.json()["roles"] if role["system"]}, {"super_admin", "viewer"})
        self.assertFalse({role["code"] for role in answer.json()["roles"]} & set(self.RETIRED_ROLES))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM roles WHERE is_system"), 2)

    def test_no_answer_shows_a_retired_role(self):
        """The six old roles are not shown anywhere, not even in the history:
        every GET route of Central, as the Super Administrator."""
        from permission_registry import RETIRED_NAMES, RETIRED_ROLES

        olga = self.users["olga"]
        with self.connect() as conn:
            for table in ("user_roles", "admin_access_grants", "access_requests", "audit_logs"):
                conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
            old = conn.execute(
                """INSERT INTO user_roles (user_id, role_id, assigned_at, revoked_at, revoke_reason)
                   SELECT %s, id, NOW() - INTERVAL '30 days', NOW(), 'Migration 1.19.0: the role was retired.'
                   FROM roles WHERE code='auditor' RETURNING id""", (olga[0],)).fetchone()[0]
            conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, target_id, user_role_id, revoked_at)
                            VALUES (%s,'server',%s,%s,NOW())""", (olga[0], self.ids["foreign"], old))
            conn.execute("""INSERT INTO access_requests (requester_id, role_id, scope_type, expires_at, reason, status)
                            SELECT %s, id, 'organization', NOW() + INTERVAL '1 day', 'need it', 'cancelled'
                            FROM roles WHERE code='security_admin'""", (olga[0],))
            conn.execute("""INSERT INTO audit_logs (action, resource_type, resource_id, details)
                            VALUES ('role.assigned','administrator',%s,
                                    '{"role_code": "operator", "roles": ["ot_admin", "viewer"],
                                      "name": "Maintenance / Support", "nested": {"role": "infrastructure_admin"}}'),
                                   ('role.retired','role','auditor','{}')""", (str(olga[1]),))
            for table in ("user_roles", "admin_access_grants", "access_requests", "audit_logs"):
                conn.execute(f"ALTER TABLE {table} ENABLE TRIGGER USER")
        values = {"admin_public_id": str(olga[1]), "public_id": str(olga[1]), "user_public_id": str(olga[1]),
                  "server_public_id": self.public["mine"], "server_id": self.public["mine"]}
        words = [f'"{code}"' for code in RETIRED_ROLES] + sorted(RETIRED_NAMES)
        seen = 0
        for route in self.api.app.routes:
            if "GET" not in getattr(route, "methods", ()) or "/ws" in route.path:
                continue
            path = route.path
            try:
                path = path.format(**values)
            except KeyError:
                continue
            body = self.client.get(path, headers={"Authorization": f"Bearer {self.boss}"}).text
            seen += 1
            with self.subTest(path=path):
                for word in words:
                    self.assertNotIn(word, body)
        self.assertGreater(seen, 40)
        # The audit itself shows the record, without the role.
        records = self.get("/api/v1/audit/logs?action=role.", self.boss).json()["records"]
        assigned = next(r for r in records if r["action"] == "role.assigned")
        self.assertEqual(assigned["roles"], ["viewer"])
        self.assertIsNone(assigned["details"]["role_code"])

    def test_a_retired_role_cannot_be_given(self):
        self.confirm(self.boss)
        invited = self.post("/api/v1/admin/invitations",
                            {"first_name": "A", "last_name": "B", "email": "op@example.com",
                             "role_code": "operator", "reason": "x", "username": "operator1",
                             "access_grants": [{"scope": "server", "target_id": self.public["mine"]}]},
                            token=self.boss, key=uuid.uuid4().hex)
        self.assertEqual(invited.status_code, 400, invited.text)
        assigned = self.post(f"/api/v1/admin/administrators/{self.users['olga'][1]}/roles",
                             {"role_code": "security_admin", "reason": "x"}, token=self.boss, key=uuid.uuid4().hex)
        self.assertIn(assigned.status_code, (400, 404, 409, 422), assigned.text)
        self.assertEqual(self.scalar("""SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                                        WHERE r.code='security_admin'"""), 0)

    def test_a_super_administrator_is_invited_without_any_access(self):
        """The Desktop offers both roles. A Super Administrator chosen in the
        invitation makes an account without access; the role itself is only the
        protected operation, possible after the registration."""
        self.confirm(self.boss)
        person = {"first_name": "Anna", "last_name": "Boss", "username": "anna", "email": "anna@example.com"}
        for extra in ({"access_grants": [{"scope": "server", "target_id": self.public["mine"]}]},
                      {"additional_roles": [{"role_code": "viewer", "reason": "x",
                                             "access_grants": [{"scope": "server", "target_id": self.public["mine"]}]}]},
                      {"denies": [{"scope": "server", "target_id": self.public["foreign"]}]}):
            with self.subTest(extra=list(extra)):
                refused = self.post("/api/v1/admin/invitations", {**person, "role_code": "super_admin", **extra},
                                    token=self.boss, key=uuid.uuid4().hex)
                self.assertEqual(refused.json().get("code"), "invalid_role_combination", refused.text)
        self.assertEqual(self.post("/api/v1/admin/invitations", {**person, "role_code": "super_admin"},
                                   token=self.viewer, key=uuid.uuid4().hex).status_code, 403)
        invited = self.post("/api/v1/admin/invitations", {**person, "role_code": "super_admin"},
                            token=self.boss, key=uuid.uuid4().hex)
        self.assertEqual(invited.status_code, 200, invited.text)
        answer = invited.json()
        self.assertTrue(answer["promotion_required"])
        self.assertEqual(answer["administrator"]["role"], "viewer")
        self.assertEqual(answer["access"], {"global": False, "grants_count": 0})
        user = self.scalar("SELECT id FROM users WHERE username='anna'")
        self.assertFalse(self.scalar("SELECT is_super_admin FROM users WHERE id=%s", user))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM admin_access_grants WHERE user_id=%s", user), 0)
        self.assertEqual(self.scalar("""SELECT string_agg(r.code, ',') FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                                        WHERE ur.user_id=%s""", user), "viewer")
        # Not before the registration: the operation is refused as not applicable.
        preview = self.post("/api/v1/operations/preview",
                            {"action": "administrator.promote_super", "object_type": "administrator",
                             "object_id": answer["administrator"]["public_id"]}, token=self.boss)
        self.assertEqual(preview.json().get("code"), "not_applicable", preview.text)

    def test_the_viewer_workspace_only_looks(self):
        workspace = self.get("/api/v1/auth/workspace", self.viewer).json()
        self.assertTrue(workspace["read_only"])
        self.assertEqual(workspace["workspace"]["code"], "viewer")
        self.assertNotIn("infrastructure.connection.view", workspace["permissions"])
        self.assertEqual(workspace["viewer_sections"], ["overview", "servers", "events", "monitoring", "security",
                                                        "map", "agents", "updates", "reports", "profile"])
        self.assertEqual(self.login("olga").json()["administrator"]["role"], "viewer")

    # ------------------------------------------------------------------ 1. the scope

    def test_1_no_server_outside_the_access(self):
        listed = self.get(f"{VIEWER}/servers", self.viewer).json()["servers"]
        self.assertEqual([server["name"] for server in listed], ["mine"])
        self.assertEqual([s["name"] for s in self.get(SERVERS, self.viewer).json()["servers"]], ["mine"])
        for path in (f"{VIEWER}/servers/{self.public['foreign']}", f"{VIEWER}/servers/{self.public['foreign']}/metrics",
                     f"{VIEWER}/servers/{uuid.uuid4()}"):
            self.assertEqual(self.get(path, self.viewer).status_code, 404, path)
        self.assertEqual(self.get(f"{SERVERS}/{self.public['foreign']}/agent", self.viewer).status_code, 403)
        self.assertEqual(self.get(f"{SERVERS}/{self.public['foreign']}/telemetry", self.viewer).status_code, 403)
        mine = self.get(f"{VIEWER}/servers/{self.public['mine']}", self.viewer)
        self.assertEqual(mine.status_code, 200, mine.text)
        metrics = self.get(f"{VIEWER}/servers/{self.public['mine']}/metrics?hours=1", self.viewer).json()
        self.assertEqual([point["value"] for point in metrics["series"]["memory"]], [40.0])
        self.assertEqual(metrics["metrics"]["cpu"], "not_collected")  # not invented

    def test_1_a_viewer_without_bindings_sees_nothing(self):
        with self.connect() as conn:
            conn.execute("UPDATE admin_access_grants SET revoked_at=NOW(), revoke_reason='test'")
        self.assertEqual(self.get(f"{VIEWER}/servers", self.viewer).json()["servers"], [])
        self.assertEqual(self.get(f"{VIEWER}/events", self.viewer).json()["events"], [])

    def test_1_a_deny_is_stronger(self):
        with self.connect() as conn:
            assignment = conn.execute("SELECT id FROM user_roles WHERE user_id=%s AND revoked_at IS NULL",
                                      (self.users["olga"][0],)).fetchone()[0]
            conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, user_role_id, effect)
                            VALUES (%s,'global',%s,'allow')""", (self.users["olga"][0], assignment))
            conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, target_id, user_role_id, effect)
                            VALUES (%s,'server',%s,%s,'deny')""", (self.users["olga"][0], self.ids["foreign"], assignment))
        names = [server["name"] for server in self.get(f"{VIEWER}/servers", self.viewer).json()["servers"]]
        self.assertEqual(names, ["mine"])

    # ------------------------------------------------------------------ 2. connection data

    def test_2_no_connection_data(self):
        secrets = ("10.9.8.7", "198.51.100.7", "rootuser", "secret.example", "2222")
        for path in (f"{VIEWER}/servers", f"{VIEWER}/servers/{self.public['mine']}", SERVERS,
                     "/api/v1/infrastructure/map", "/api/v1/ssh/bastions", f"{VIEWER}/agents", f"{VIEWER}/security"):
            answer = self.get(path, self.viewer)
            self.assertEqual(answer.status_code, 200, (path, answer.text))
            for secret in secrets:
                self.assertNotIn(secret, answer.text, (path, secret))
        shown = self.get(SERVERS, self.boss).json()["servers"]
        self.assertIn("10.9.8.7", {server["management_ip"] for server in shown})  # the Super Administrator sees it

    # ------------------------------------------------------------------ 3, 4. no change, not even directly

    def test_3_4_every_change_is_refused(self):
        self.confirm(self.viewer)
        mine, olga, boss = self.public["mine"], self.users["olga"][1], self.users["boss"][1]
        requests = [
            ("POST", SERVERS, {"name": "new"}),
            ("PUT", f"{SERVERS}/{mine}", {"name": "renamed"}),
            ("POST", f"{SERVERS}/{mine}/archive", {}),
            ("POST", "/api/v1/infrastructure/networks", {"name": "n", "data_center_id": 1}),
            ("POST", f"{SERVERS}/{mine}/enrollment", {}),
            ("POST", f"{SERVERS}/{mine}/agent", {"modules": {"security.ports": False}}),
            ("POST", f"{SERVERS}/{mine}/agent/revoke", {}),
            ("POST", f"/api/v1/servers/{mine}/operations", {"operation": "service.restart"}),
            ("POST", "/api/v1/ssh/sessions", {"server": mine}),
            ("POST", "/api/v1/security/incidents", {"title": "x"}),
            ("PUT", "/api/v1/security/policies/x", {}),
            ("POST", "/api/v1/maintenance/tasks", {"server": mine, "title": "x"}),
            ("POST", f"/api/v1/notifications/{uuid.uuid4()}/ack", {}),
            ("PUT", "/api/v1/notifications/policy", {}),
            ("POST", "/api/v1/admin/invitations", {"role_code": "viewer"}),
            ("POST", f"/api/v1/admin/administrators/{olga}/roles", {"role_code": "viewer", "reason": "x"}),
            ("POST", f"/api/v1/admin/administrators/{boss}/block", {"reason": "x"}),
            ("POST", f"/api/v1/admin/administrators/{olga}/bindings", {}),
            ("POST", "/api/v1/admin/roles", {"code": "mine_all", "permissions": ["infrastructure.update"]}),
            ("POST", "/api/v1/access/requests", {"role_code": "viewer"}),
            ("POST", "/api/v1/databases", {}),
            ("POST", "/api/v1/security-keys/register/begin", {}),
        ]
        for method, path, body in requests:
            with self.subTest(f"{method} {path}"):
                answer = self.client.request(method, path, json=body,
                                             headers={"Authorization": "Bearer " + self.viewer,
                                                      "Idempotency-Key": uuid.uuid4().hex})
                self.assertEqual(self.code(answer), (403, "not_permitted"), answer.text)
        self.assertEqual(self.scalar("SELECT name FROM servers WHERE id=%s", self.ids["mine"]), "mine")
        # Only the own sign-in and messages.
        self.assertEqual(self.post("/api/v1/notifications/read-all", token=self.viewer).status_code, 200)

    # ------------------------------------------------------------------ 5, 6. events and logs

    def test_5_events_only_of_own_servers(self):
        events = self.get(f"{VIEWER}/events?days=1", self.viewer).json()["events"]
        self.assertEqual([event["description"] for event in events], ["key on mine (mine)"])
        foreign = self.scalar("SELECT public_id FROM security_events WHERE server_id=%s", self.ids["foreign"])
        self.assertEqual(self.get(f"{VIEWER}/events/{foreign}", self.viewer).status_code, 404)
        self.assertEqual(self.get(f"{VIEWER}/events?server={self.public['foreign']}", self.viewer).status_code, 404)
        admin = self.get("/api/v1/admin/events", self.viewer).json()["events"]
        self.assertEqual({event["details"].get("server") for event in admin}, {"mine"})
        filtered = self.get(f"{VIEWER}/events?severity=critical", self.viewer).json()["events"]
        self.assertEqual(filtered, [])
        by_category = self.get(f"{VIEWER}/events?category=security&source=agent", self.viewer).json()
        self.assertEqual(by_category["pagination"]["total"], 1)

    def test_5_a_deny_on_events_hides_them(self):
        with self.connect() as conn:
            assignment = conn.execute("SELECT id FROM user_roles WHERE user_id=%s AND revoked_at IS NULL",
                                      (self.users["olga"][0],)).fetchone()[0]
            conn.execute("""INSERT INTO admin_access_grants (user_id, scope_type, target_id, user_role_id, effect,
                                                             permissions)
                            VALUES (%s,'server',%s,%s,'deny',ARRAY['security.events.view'])""",
                         (self.users["olga"][0], self.ids["mine"], assignment))
        self.assertEqual(self.get(f"{VIEWER}/events", self.viewer).json()["events"], [])
        self.assertEqual([s["name"] for s in self.get(f"{VIEWER}/servers", self.viewer).json()["servers"]], ["mine"])

    def test_6_no_logs_through_other_doors(self):
        for path in ("/api/v1/audit/logs", "/api/v1/audit/logs/export", "/api/v1/security/incidents",
                     "/api/v1/security/policies", "/api/v1/admin/users",
                     "/api/v1/access/who?permission=infrastructure.view", "/api/v1/maintenance/tasks",
                     "/api/v1/databases"):
            with self.subTest(path):
                self.assertIn(self.get(path, self.viewer).status_code, (403, 404), path)
        # Protected operations: only those one started oneself (a Viewer starts none).
        self.assertEqual(self.get("/api/v1/operations", self.viewer).json()["operations"], [])
        with self.connect() as conn:
            conn.execute("""INSERT INTO server_operation_runs (server_id, user_id, operation, parameters, login_user,
                                command, status, permission, expires_at)
                            VALUES (%s,%s,'diagnostics.disk','{}','svc','df -h','succeeded','servers.diagnostics.run',
                                    NOW() + INTERVAL '1 hour')""",
                         (self.ids["foreign"], self.users["boss"][0]))
        self.assertEqual(self.get("/api/v1/operation-runs", self.viewer).json()["runs"], [])
        self.assertEqual(self.get("/api/v1/ssh/sessions", self.viewer).json()["sessions"], [])

    # ------------------------------------------------------------------ 7. own profile

    def test_7_own_settings_give_nothing(self):
        answer = self.client.put("/api/v1/notifications/preferences",
                                 json={"categories": ["administration"], "levels": ["critical"], "timezone": "UTC"},
                                 headers={"Authorization": "Bearer " + self.viewer})
        self.assertIn(answer.status_code, (200, 422), answer.text)
        workspace = self.get("/api/v1/auth/workspace", self.viewer).json()
        self.assertTrue(workspace["read_only"])
        self.assertFalse(workspace["user"]["is_super_admin"])
        self.assertEqual(set(workspace["permissions"]),
                         {"infrastructure.view", "agents.view", "security.events.view", "security.ports.view",
                          "reports.infrastructure.view", "ssh.sessions.view", "servers.operations.view"})
        available = self.get("/api/v1/notifications/preferences", self.viewer).json()["available"]["categories"]
        self.assertNotIn("administration", available)

    # ------------------------------------------------------------------ 8, 9. the Super Administrator

    def test_8_super_administrator_keeps_everything(self):
        workspace = self.get("/api/v1/auth/workspace", self.boss).json()
        self.assertTrue(workspace["user"]["is_super_admin"])
        import permission_registry as registry

        self.assertEqual(set(workspace["permissions"]), {p.code for p in registry.available()})
        for section in ("access", "operations", "audit", "network", "incidents", "policies"):
            self.assertIn(section, workspace["sections"])
        self.assertEqual(self.get(f"{SERVERS}/{self.public['foreign']}/agent", self.boss).status_code, 200)

    def test_9_the_last_super_administrator_stays(self):
        self.confirm(self.boss)
        boss = self.users["boss"][1]
        own = self.post(f"/api/v1/admin/administrators/{boss}/block", {"reason": "x"}, token=self.boss,
                        key=uuid.uuid4().hex)
        self.assertEqual(self.code(own), (403, "own_account"))
        deleted = self.post(f"/api/v1/admin/administrators/{boss}/delete", {"reason": "x"}, token=self.boss,
                            key=uuid.uuid4().hex)
        self.assertGreaterEqual(deleted.status_code, 400, deleted.text)
        # A Viewer cannot do it either.
        self.confirm(self.viewer)
        by_viewer = self.post(f"/api/v1/admin/administrators/{boss}/block", {"reason": "x"}, token=self.viewer,
                              key=uuid.uuid4().hex)
        self.assertEqual(self.code(by_viewer), (403, "not_permitted"))
        self.assertEqual(self.scalar("""SELECT COUNT(*) FROM users WHERE is_super_admin AND status='active'
                                        AND deleted_at IS NULL"""), 1)
