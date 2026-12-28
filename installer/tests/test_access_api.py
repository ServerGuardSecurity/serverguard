"""Access control of 1.13.0 against the real API and database.

The enterprise (as in test_roles.py): data center "plant" with an IT network
(group, server, and a subnet) and an OT network (group, server); data center
"other" with one IT server.
"""

import uuid

import psycopg
import pytest

import permission_registry as registry
from tests.central import CentralTest, switch_role

pytestmark = [pytest.mark.integration, pytest.mark.security]


class AccessTestBase(CentralTest):
    """The enterprise and helpers, without tests (shared with test_access_invitations.py)."""

    def setUp(self):
        super().setUp()
        organization = self.main_organization()
        self.ids, self.public = {}, {}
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
            add("subnet", """INSERT INTO network_subnets (organization_id, network_zone_id, name, cidr, address_family)
                VALUES (%s,%s,'office','10.1.0.0/24',4)""", (organization, self.ids["zone_it"]))
            add("server_sub", """INSERT INTO servers (organization_id, data_center_id, network_zone_id, network_subnet_id,
                name) VALUES (%s,%s,%s,%s,'srv-sub')""",
                (organization, self.ids["plant"], self.ids["zone_it"], self.ids["subnet"]))
        self.boss = self.signed_in()["token"]
        self.confirm(self.boss)

    # ------------------------------------------------------------------ help

    def person(self, name, role, *grants, expires=None):
        with self.connect() as conn:
            self.users[name] = conn.execute(
                """INSERT INTO users (username, email, password_hash, is_active, status)
                   VALUES (%s,%s,%s,TRUE,'active') RETURNING id, public_id""",
                (name, name + "@example.com", self.hash),
            ).fetchone()
            if role:
                switch_role(conn, self.users[name][0], role, expires)
            for kind, key in grants:
                conn.execute("INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,%s,%s)",
                             (self.users[name][0], kind, self.ids[key]))
        return self.signed_in(name)["token"]

    def request(self, method, path, token, body=None, **params):
        headers = {"Authorization": "Bearer " + token, "Idempotency-Key": uuid.uuid4().hex}
        return self.client.request(method, path, json=body, headers=headers, params=params or None)

    def bind(self, name, token=None, **body):
        body.setdefault("reason", "test")
        return self.request("POST", f"/api/v1/admin/administrators/{self.users[name][1]}/bindings",
                            token or self.boss, body)

    def server(self, key, token):
        """200 if the server is in the list of the person, else 404 (as a route answers for others' objects)."""
        answer = self.get("/api/v1/infrastructure/servers", token)
        if answer.status_code != 200:
            return answer.status_code
        names = {server["name"] for server in answer.json()["servers"]}
        return 200 if {"server_it": "srv-it", "server_ot": "srv-ot", "server_x": "srv-x",
                       "server_sub": "srv-sub"}[key] in names else 404

    def check(self, token, permission, key=None, scope="server"):
        params = {"permission": permission}
        if key:
            params.update(scope_type=scope, target_id=self.public[key])
        answer = self.request("GET", "/api/v1/access/check", token, **params)
        return answer.status_code, answer.json().get("decision", {}).get("code") or answer.json().get("code")

    def custom_role(self, code, permissions, domain="all", token=None):
        return self.request("POST", "/api/v1/admin/roles", token or self.boss,
                            {"code": code, "name": code.title(), "domain": domain, "permissions": permissions})


class AccessApiTest(AccessTestBase):
    # ------------------------------------------------------------------ registry and checks

    def test_registry_for_every_role(self):
        token = self.person("vera", "viewer", ("data_center", "plant"))
        answer = self.get("/api/v1/access/permissions", token)
        self.assertEqual(answer.status_code, 200, answer.text)
        codes = {p["code"]: p for p in answer.json()["permissions"]}
        self.assertEqual(len(codes), len(registry.PERMISSIONS))
        self.assertTrue(codes["ssh.connect"]["dangerous"])
        self.assertIn("subnet", answer.json()["levels"])
        self.assertEqual(self.client.get("/api/v1/access/permissions").status_code, 401)

    def test_check_tells_the_reason_and_nothing_about_others(self):
        token = self.person("oleg", "operator", ("data_center", "plant"))
        self.assertEqual(self.check(token, "agents.enroll", "server_it"), (200, "allowed"))
        self.assertEqual(self.check(token, "infrastructure.update", "server_it"), (200, "permission_denied"))
        self.assertEqual(self.check(token, "agents.enroll", "server_x")[0], 404)
        self.assertEqual(self.check(token, "agents.fly", "server_it"), (200, "unknown_permission"))

    def test_explain_for_the_one_who_manages_access(self):
        self.person("oleg", "operator", ("data_center", "plant"))
        answer = self.request("GET", "/api/v1/access/explain", self.boss, administrator=str(self.users["oleg"][1]),
                              permission="agents.enroll", scope_type="server", target_id=self.public["server_it"])
        self.assertEqual(answer.status_code, 200, answer.text)
        decision = answer.json()["decision"]
        self.assertEqual((decision["allowed"], decision["role"], decision["binding"]["scope_type"]),
                         (True, "operator", "data_center"))
        oleg = self.signed_in("oleg")["token"]
        refused = self.request("GET", "/api/v1/access/explain", oleg, administrator=str(self.users["oleg"][1]),
                               permission="agents.view")
        self.assertEqual(refused.status_code, 403)

    # ------------------------------------------------------------------ deny

    def test_deny_is_stronger_than_the_grant_above_it(self):
        token = self.person("oleg", "operator", ("data_center", "plant"))
        self.assertEqual(self.server("server_it", token), 200)
        answer = self.bind("oleg", scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.server("server_it", token), 404)
        self.assertEqual(self.server("server_ot", token), 200)
        self.assertEqual(self.check(token, "agents.enroll", "server_it")[0], 404)

        binding = answer.json()["binding"]
        revoked = self.request("POST", f"/api/v1/admin/bindings/{binding}/revoke", self.boss, {"reason": "done"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertEqual(self.server("server_it", token), 200)
        again = self.request("POST", f"/api/v1/admin/bindings/{binding}/revoke", self.boss, {"reason": "done"})
        self.assertEqual(again.json()["code"], "already_revoked")

    def test_bindings_are_history(self):
        self.person("oleg", "operator", ("data_center", "plant"))
        self.bind("oleg", scope_type="server", target_id=self.public["server_it"], effect="deny")
        with self.connect_app() as conn, conn.cursor() as cur:
            with self.assertRaises(psycopg.Error) as caught:
                cur.execute("DELETE FROM admin_access_grants WHERE effect='deny'")
            self.assertIn("binding_is_history", str(caught.exception))
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("UPDATE admin_access_grants SET effect='allow' WHERE effect='deny'")
        history = self.get(f"/api/v1/admin/administrators/{self.users['oleg'][1]}/bindings", self.boss).json()
        self.assertEqual({(b["effect"], b["scope_type"], b["state"]) for b in history["bindings"]},
                         {("allow", "data_center", "active"), ("deny", "server", "active")})
        actions = self.scalar("SELECT array_agg(action) FROM audit_logs WHERE action LIKE 'access.binding%%'")
        self.assertEqual(actions, ["access.binding.deny"])

    def test_a_super_administrator_cannot_be_denied_and_full_power_stays_protected(self):
        self.person("oleg", "operator", ("data_center", "plant"))
        with self.connect() as conn:
            conn.execute("UPDATE users SET is_super_admin=TRUE WHERE username='olga'")
        olga = self.bind("olga", scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(olga.status_code, 422, olga.text)
        everything = self.bind("oleg", scope_type="global")
        self.assertEqual(everything.json()["code"], "protected_operation_required")
        deny_all = self.bind("oleg", scope_type="global", effect="deny", permissions=["agents.enroll"])
        self.assertEqual(deny_all.status_code, 200, deny_all.text)
        token = self.signed_in("oleg")["token"]
        self.assertEqual(self.check(token, "agents.enroll", "server_it"), (200, "scope_denied"))
        self.assertEqual(self.check(token, "agents.view", "server_it"), (200, "allowed"))

    def test_password_is_needed_again_to_change_access(self):
        self.person("oleg", "operator", ("data_center", "plant"))
        fresh = self.signed_in()["token"]
        answer = self.bind("oleg", fresh, scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(answer.json()["code"], "confirmation_required")

    # ------------------------------------------------------------------ assignments, conditions, periods

    def test_scope_of_one_role_only(self):
        token = self.person("oleg", "operator")
        with self.connect() as conn:
            conn.execute("""INSERT INTO user_roles (user_id, role_id, reason)
                            SELECT %s, id, 'test' FROM roles WHERE code='viewer'""", (self.users["oleg"][0],))
            roles = dict(conn.execute("""SELECT r.code, ur.public_id FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                                         WHERE ur.user_id=%s AND ur.revoked_at IS NULL""",
                                      (self.users["oleg"][0],)).fetchall())
        self.assertEqual(self.bind("oleg", scope_type="server", target_id=self.public["server_it"],
                                   assignment=str(roles["operator"])).status_code, 200)
        self.assertEqual(self.bind("oleg", scope_type="data_center", target_id=self.public["other"],
                                   assignment=str(roles["viewer"])).status_code, 200)
        self.assertEqual(self.check(token, "agents.enroll", "server_it"), (200, "allowed"))
        self.assertEqual(self.check(token, "agents.view", "server_x"), (200, "allowed"))  # as a Viewer
        self.assertEqual(self.check(token, "agents.enroll", "server_x"), (200, "scope_denied"))  # not as Operator
        other = self.bind("oleg", scope_type="server", target_id=self.public["server_ot"], assignment=str(uuid.uuid4()))
        self.assertEqual(other.status_code, 404)

    def test_condition_and_period(self):
        token = self.person("oleg", "operator")
        answer = self.bind("oleg", scope_type="data_center", target_id=self.public["plant"],
                           conditions={"client_networks": ["192.0.2.0/24"]})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.check(token, "agents.view", "server_it")[1], "condition_not_met")
        broken = self.bind("oleg", scope_type="server", target_id=self.public["server_it"],
                           conditions={"weather": "sunny"})
        self.assertEqual(broken.json()["code"], "invalid_binding")
        later = self.bind("oleg", scope_type="server", target_id=self.public["server_ot"],
                          starts_at="2099-01-01T00:00:00+00:00")
        self.assertEqual(later.status_code, 200, later.text)
        self.assertEqual(self.server("server_ot", token), 404)
        states = {b["state"] for b in self.get(f"/api/v1/admin/administrators/{self.users['oleg'][1]}/bindings",
                                               self.boss).json()["bindings"]}
        self.assertEqual(states, {"active", "scheduled"})

    def test_subnet_level(self):
        token = self.person("oleg", "operator")
        self.assertEqual(self.bind("oleg", scope_type="subnet", target_id=self.public["subnet"]).status_code, 200)
        self.assertEqual(self.server("server_sub", token), 200)
        self.assertEqual(self.server("server_it", token), 404)  # in the zone, not in the subnet
        with self.connect() as conn, self.assertRaises(psycopg.Error):
            conn.execute("UPDATE servers SET network_subnet_id=%s WHERE id=%s",
                         (self.ids["subnet"], self.ids["server_ot"]))  # the subnet of another zone

    # ------------------------------------------------------------------ custom roles and delegation

    def test_custom_role_lifecycle(self):
        answer = self.custom_role("ot_watch", ["agents.view", "agents.enroll", "infrastructure.view"], "ot")
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(self.custom_role("ot_watch", ["agents.view"]).json()["code"], "role_exists")
        self.assertEqual(self.custom_role("viewer", ["agents.view"]).status_code, 422)
        self.assertEqual(self.custom_role("bad_one", ["agents.fly"]).json()["code"], "unknown_permission")
        catalog = {r["code"]: r for r in self.get("/api/v1/admin/roles", self.boss).json()["roles"]}
        self.assertFalse(catalog["ot_watch"]["system"])
        self.assertTrue(catalog["viewer"]["system"])

        token = self.person("ivan", None, ("data_center", "plant"))
        assigned = self.request("POST", f"/api/v1/admin/administrators/{self.users['ivan'][1]}/roles", self.boss,
                                {"role_code": "ot_watch", "reason": "night shift"})
        self.assertEqual(assigned.status_code, 200, assigned.text)
        token = self.signed_in("ivan")["token"]
        self.assertEqual(self.check(token, "agents.enroll", "server_ot"), (200, "allowed"))
        self.assertEqual(self.check(token, "agents.enroll", "server_it")[0], 404)  # an IT server: not even seen

        changed = self.request("PUT", "/api/v1/admin/roles/ot_watch", self.boss,
                               {"code": "ot_watch", "name": "OT watch", "domain": "ot",
                                "permissions": ["agents.view", "infrastructure.view"]})
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertEqual(self.check(token, "agents.enroll", "server_ot")[1], "permission_denied")
        self.assertEqual(self.request("PUT", "/api/v1/admin/roles/viewer", self.boss,
                                      {"code": "viewer", "name": "V", "permissions": ["agents.view"]}).status_code, 422)

        archived = self.request("POST", "/api/v1/admin/roles/ot_watch/archive", self.boss, {"reason": "not needed"})
        self.assertEqual((archived.status_code, archived.json()["ended_assignments"]), (200, 1))
        self.assertEqual(self.check(token, "agents.view", "server_ot")[1], "permission_denied")
        system = self.request("POST", "/api/v1/admin/roles/viewer/archive", self.boss, {"reason": "x"})
        self.assertEqual(system.json()["code"], "system_role")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'role.custom.%%'"), 3)

    def test_only_a_super_administrator_makes_roles(self):
        olga = self.signed_in("olga")["token"]
        self.confirm(olga)
        self.assertEqual(self.custom_role("mine", ["agents.view"], token=olga).status_code, 403)

    def test_nobody_gives_more_than_they_have(self):
        answer = self.custom_role("access_lead", ["access.bindings.manage", "infrastructure.view", "agents.view",
                                                  "agents.enroll"])
        self.assertEqual(answer.status_code, 200, answer.text)
        lead = self.person("lena", None, ("data_center", "plant"))
        self.request("POST", f"/api/v1/admin/administrators/{self.users['lena'][1]}/roles", self.boss,
                     {"role_code": "access_lead", "reason": "team lead"})
        self.person("oleg", "viewer")
        lead = self.signed_in("lena")["token"]
        self.confirm(lead)
        whole = self.bind("oleg", lead, scope_type="server", target_id=self.public["server_it"])
        self.assertEqual(whole.json()["code"], "delegation_denied")  # the Viewer's reports and events are not hers
        given = self.bind("oleg", lead, scope_type="server", target_id=self.public["server_it"],
                          permissions=["infrastructure.view", "agents.view"])
        self.assertEqual(given.status_code, 200, given.text)
        outside = self.bind("oleg", lead, scope_type="server", target_id=self.public["server_x"])
        self.assertEqual(outside.status_code, 404)  # not even hers to see
        self.person("sam", "security_admin")
        more = self.bind("sam", lead, scope_type="server", target_id=self.public["server_it"])
        self.assertEqual(more.json()["code"], "delegation_denied")  # the incidents of a Security Administrator
        own = self.bind("lena", lead, scope_type="server", target_id=self.public["server_x"])
        self.assertEqual(own.json()["code"], "own_account")
        deny = self.bind("sam", lead, scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(deny.status_code, 200, deny.text)  # taking away is always within her powers
