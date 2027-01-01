"""Protected operations and the rights of the database roles.

Approvals are given through the API: with the password, as after the
installation, and once more with keys being required. Those keys are software
(authenticator.py); how they are registered and checked: test_security_keys.py.
"""

import hashlib
import json
import threading
import unittest
import uuid
from contextlib import contextmanager

from tests.central import DSN, INSTALLER, SCHEMA, CentralTest, create_database, switch_role

OPERATIONS = "/api/v1/operations"
ARCHIVE = "infrastructure.archive"


class Refused(Exception):
    """The API refused a step of an approval."""


class ProtectedOperationsTest(CentralTest):
    KEYS = False  # whether security keys are required

    def setUp(self):
        super().setUp()
        from protected_operations import OperationWorker

        self.worker = OperationWorker(self.connect_app)
        with self.connect() as conn:
            conn.execute("UPDATE protected_settings SET execution_enabled=TRUE, keys_required=%s", (self.KEYS,))
            conn.execute("DELETE FROM server_telemetry_history")
            conn.execute("SELECT sg_ensure_organization()")
        self.organization = self.main_organization()

    # ------------------------------------------------------------------ help

    def sql(self, statement, *values):
        with self.connect() as conn:
            conn.execute(statement, values)

    def infrastructure(self, servers=2):
        """One data center with a network, a group and servers. Returns {type: public id}."""
        with self.connect() as conn:

            def insert(table, returning="id, public_id", **values):
                return conn.execute(
                    f"INSERT INTO {table} ({','.join(values)}) VALUES ({','.join(['%s'] * len(values))}) "
                    f"RETURNING {returning}",
                    tuple(values.values()),
                ).fetchone()

            place = {"organization_id": self.organization}
            dc = insert("data_centers", name="DC", **place)
            place["data_center_id"] = dc[0]
            zone = insert("network_zones", name="Net", **place)
            place["network_zone_id"] = zone[0]
            group = insert("server_groups", name="Group", **place)
            place["server_group_id"] = group[0]
            created = {
                "data_center": str(dc[1]),
                "network_zone": str(zone[1]),
                "server_group": str(group[1]),
                "ids": {"data_center_id": dc[0], "network_zone_id": zone[0], "server_group_id": group[0]},
                "tokens": [],
            }
            for number in range(servers):
                server = insert("servers", name=f"s{number}", status="online", **place)
                token = uuid.uuid4().hex * 2
                insert(
                    "server_agents",
                    "id",
                    server_id=server[0],
                    agent_status="active",
                    agent_token_hash=hashlib.sha256(token.encode()).hexdigest(),
                )
                conn.execute(
                    """INSERT INTO server_telemetry_history (server_id, collected_at, telemetry)
                             VALUES (%s,NOW(),'{}')""",
                    (server[0],),
                )
                created["tokens"].append(token)
                created.setdefault("server", str(server[1]))
                created["ids"].setdefault("server_id", server[0])
        return created

    def add_super(self, name="anna", organization=True, **columns):
        values = {"super_admin_since": "2020-01-01", "super_admin_confirmed": True, **columns}
        with self.connect() as conn:
            user = conn.execute(
                f"""INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status, {",".join(values)})
                VALUES (%s,%s,%s,TRUE,TRUE,'active',{",".join(["%s"] * len(values))}) RETURNING id, public_id""",
                (name, name + "@example.com", self.hash, *values.values()),
            ).fetchone()
            if organization:
                conn.execute(
                    "INSERT INTO organization_members (organization_id, user_id) VALUES (%s,%s)",
                    (self.organization if organization is True else organization, user[0]),
                )
        self.users[name] = user

    def token(self, name="boss"):
        return self.signed_in(name)["token"]

    def key(self, *arguments, **options):
        """Without the requirement there are no keys at all."""
        return super().key(*arguments, **options) if self.KEYS else None

    def preview(self, token, kind, public_id, action=ARCHIVE):
        return self.post(
            OPERATIONS + "/preview", {"action": action, "object_type": kind, "object_id": public_id}, token=token
        )

    def ask(self, token, kind, public_id, action=ARCHIVE, **changes):
        shown = self.preview(token, kind, public_id, action)
        if shown.status_code != 200:
            return shown
        return self.post(
            OPERATIONS,
            {
                "action": action,
                "object_type": kind,
                "object_id": public_id,
                "reason": "Test reason",
                "include_children": True,
                "snapshot_hash": shown.json()["preview"]["snapshot_hash"],
                **changes,
            },
            token=token,
        )

    def operation(self, token, kind, public_id, action=ARCHIVE):
        answer = self.ask(token, kind, public_id, action)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["operation"]["id"]

    def approve(self, token, operation, key, confirm=True):
        """Password, and challenge and signature of the key if keys are required.
        Returns the status of the operation."""
        if confirm:
            self.confirm(token)
        if not self.KEYS:
            answer = self.post(f"{OPERATIONS}/{operation}/approve", token=token)
            if answer.status_code != 200:
                raise Refused(answer.json()["code"])
            return answer.json()["operation"]["status"]
        answer = self.post(f"{OPERATIONS}/{operation}/challenge", token=token)
        if answer.status_code == 200:
            answer = self.post(f"{OPERATIONS}/{operation}/approve", key.get(answer.json()), token=token)
        if answer.status_code != 200:
            raise Refused(answer.json()["code"])
        return answer.json()["operation"]["status"]

    @contextmanager
    def refused(self, code):
        import psycopg

        with self.assertRaises((psycopg.Error, Refused)) as caught:
            yield
        if isinstance(caught.exception, Refused):
            return self.assertEqual(str(caught.exception), code)
        self.assertEqual((caught.exception.sqlstate, caught.exception.diag.message_primary), ("SG001", code))

    def wait_over(self, operation, seconds=86401):
        """As if the waiting period had passed."""
        with self.connect() as conn:
            conn.execute(
                """UPDATE protected_operations SET execute_after=execute_after - %(s)s * INTERVAL '1 second',
                         execute_before=execute_before - %(s)s * INTERVAL '1 second' WHERE public_id=%(o)s""",
                {"s": seconds, "o": operation},
            )
            conn.execute(
                """UPDATE operation_approvals SET approved_at=approved_at - %s * INTERVAL '1 second'
                         WHERE operation_id=(SELECT id FROM protected_operations WHERE public_id=%s)""",
                (seconds, operation),
            )

    def ready(self, kind, public_id, action=ARCHIVE, name="boss"):
        """An approved HIGH operation whose waiting period is over."""
        token = self.token(name)
        operation = self.operation(token, kind, public_id, action)
        self.assertEqual(self.approve(token, operation, self.key(name)), "WAITING")
        self.wait_over(operation, 301)
        return operation

    def status(self, operation):
        return self.scalar(
            "SELECT status || COALESCE(':' || last_error, '') FROM protected_operations WHERE public_id=%s", operation
        )

    def alive(self):
        """Objects that are not archived, without those of the installation."""
        return tuple(
            self.scalar(
                f"SELECT COUNT(*) FROM {table} WHERE deleted_at IS NULL AND name <> ALL(%s)",
                ["Default Data Center", "IT Network"],
            )
            for table in ("data_centers", "network_zones", "server_groups", "servers")
        )

    # --------------------------------------------- without confirmation: refused

    def test_01_04_nothing_is_deleted_without_confirmation(self):
        boss, place = self.token(), self.infrastructure()
        before = self.alive()
        for kind in ("data_center", "network_zone", "server_group", "server"):
            operation = self.operation(boss, kind, place[kind])

            def without(operation=operation):
                return self.post(f"{OPERATIONS}/{operation}/approve", token=boss).json()["code"]

            self.assertEqual(without(), "confirmation_required")  # signing in is not enough
            self.assertEqual(self.post("/api/v1/auth/confirm", {"password": "wrong"}, token=boss).status_code, 403)
            self.assertEqual(without(), "confirmation_required")
            if self.KEYS:
                self.confirm(boss)
                self.assertEqual(without(), "security_key_required")
                with self.refused("security_key_invalid"):
                    self.approve(boss, operation, None)
            self.assertEqual(self.worker.run_once(), {})
            self.assertEqual(self.worker.execute(operation), "PENDING_APPROVAL")
            self.post(f"{OPERATIONS}/{operation}/cancel", {"reason": "next one"}, token=boss)
        self.assertEqual(self.alive(), before)

    def test_13_old_endpoints_only_refuse(self):
        boss, place = self.token(), self.infrastructure()
        self.confirm(boss)
        before, headers = self.alive(), {"Authorization": "Bearer " + boss, "Idempotency-Key": uuid.uuid4().hex}
        paths = {
            "servers": "server",
            "server-groups": "server_group",
            "networks": "network_zone",
            "data-centers": "data_center",
        }
        for path, kind in paths.items():
            answer = self.client.delete(f"/api/v1/infrastructure/{path}/{place[kind]}", headers=headers)
            self.assertEqual((answer.status_code, answer.json()["code"]), (403, "protected_operation_required"))
        olga = f"/api/v1/admin/administrators/{self.users['olga'][1]}"
        self.assertEqual(self.client.delete(olga, headers=headers).status_code, 403)
        self.assertEqual(self.post(olga + "/delete", token=boss, key=uuid.uuid4().hex).status_code, 403)
        self.assertEqual(
            self.post(
                olga + "/access", {"access_grants": [{"scope": "global"}]}, token=boss, key=uuid.uuid4().hex
            ).json()["code"],
            "protected_operation_required",
        )
        person = {"first_name": "A", "last_name": "B", "username": "puppet", "email": "p@example.com"}
        # A Super Administrator chosen in the invitation is an account without access
        # (test_two_roles); access to everything in an invitation is a bypass.
        for extra in ({"role_code": "viewer", "access_grants": [{"scope": "global"}]},):
            self.assertEqual(
                self.post("/api/v1/admin/invitations", {**person, **extra}, token=boss, key=uuid.uuid4().hex).json()[
                    "code"
                ],
                "protected_operation_required",
            )
        self.assertEqual(self.alive(), before)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users WHERE deleted_at IS NULL"), 2)
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='protected_operation_bypass'"), 8
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE result='denied'"), 8)

    def test_limited_invitation_and_access_still_work(self):
        boss, place = self.token(), self.infrastructure()
        self.confirm(boss)
        grants = [{"scope": "server", "target_id": place["server"]}]
        answer = self.post(
            "/api/v1/admin/invitations",
            {
                "first_name": "A",
                "last_name": "B",
                "username": "helper",
                "email": "h@example.com",
                "role_code": "viewer",
                "access_grants": grants,
            },
            token=boss,
            key=uuid.uuid4().hex,
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        path = f"/api/v1/admin/administrators/{answer.json()['administrator']['public_id']}"
        grants = [{"scope": "data_center", "target_id": place["data_center"]}]
        self.assertEqual(
            self.post(path + "/access", {"access_grants": grants}, token=boss, key=uuid.uuid4().hex).status_code, 200
        )
        self.assertEqual(self.post(path + "/invitation", {}, token=boss, key=uuid.uuid4().hex).status_code, 200)

    # ------------------------------------------------------ asking and approval

    def test_preview_shows_the_consequences(self):
        boss, place = self.token(), self.infrastructure(servers=3)
        first = place["ids"]["server_id"]
        self.sql(
            "UPDATE servers SET metadata=jsonb_build_object('connection', jsonb_build_object('parent', %s::bigint)) WHERE id=%s",
            first,
            first + 1,
        )
        shown = self.preview(boss, "data_center", place["data_center"]).json()["preview"]
        self.assertEqual(
            (shown["level"], shown["object_count"], shown["wait_seconds"], shown["needs_second"]),
            ("HIGH", 6, 300, False),
        )
        self.assertEqual((shown["needs_password"], shown["needs_key"]), (True, self.KEYS))
        self.assertEqual(
            {
                k: shown["counts"][k]
                for k in ("network_zone", "server_group", "server", "agent", "controllers", "online_servers")
            },
            {"network_zone": 1, "server_group": 1, "server": 3, "agent": 3, "controllers": 1, "online_servers": 3},
        )
        self.assertNotIn("target", shown)
        shown = self.preview(boss, "server", place["server"]).json()["preview"]
        self.assertEqual(shown["counts"]["servers_losing_controller"], 1)

    def test_12_children_need_an_explicit_plan(self):
        boss, place = self.token(), self.infrastructure()
        answer = self.ask(boss, "data_center", place["data_center"], include_children=False)
        self.assertEqual((answer.status_code, answer.json()["code"]), (409, "has_children"))
        answer = self.ask(boss, "data_center", place["data_center"], snapshot_hash="0" * 64)
        self.assertEqual(answer.json()["code"], "object_changed")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM protected_operations"), 0)

    def test_level_comes_from_central(self):
        self.add_super()
        boss, place = self.token(), self.infrastructure(servers=8)  # 11 objects
        answer = self.ask(boss, "data_center", place["data_center"], level="LOW", wait_seconds=0, policy="agent.enroll")
        shown = answer.json()["operation"]
        self.assertEqual(
            (shown["level"], shown["policy"], shown["needs_second"]), ("CRITICAL", "infrastructure.archive_mass", True)
        )
        for action in (
            "organization.archive",
            "object.move",
            "archive.purge",
            "policy.weaken",
            "agent.revoke",
            "nonsense",
        ):
            self.assertEqual(
                self.ask(boss, "data_center", place["data_center"], action).json()["code"], "unknown_action"
            )

    def test_many_small_requests_become_a_mass_deletion(self):
        self.add_super()
        boss = self.token()
        levels = []
        for _ in range(3):
            place = self.infrastructure(servers=2)  # 5 objects
            levels.append(self.ask(boss, "data_center", place["data_center"]).json()["operation"]["level"])
        self.assertEqual(levels, ["HIGH", "HIGH", "CRITICAL"])

    def test_password_has_to_be_entered_for_this_operation(self):
        boss, place, key = self.token(), self.infrastructure(), self.key()
        self.confirm(boss)  # before the operation exists
        operation = self.operation(boss, "server", place["server"])
        with self.refused("confirmation_required"):
            self.approve(boss, operation, key, confirm=False)
        self.assertEqual(self.approve(boss, operation, key), "WAITING")

    # ------------------------------------------------- only Super Administrators

    def test_administrators_and_viewers_have_no_part_in_it(self):
        self.add_super()
        place, other = self.infrastructure(), self.infrastructure(servers=8)
        boss, olga = self.token(), self.token("olga")
        own = self.operation(boss, "server", place["server"])
        critical = self.operation(boss, "data_center", other["data_center"])
        self.approve(boss, critical, self.key())
        key = self.key("olga")
        self.sql("INSERT INTO admin_access_grants (user_id, scope_type) VALUES (%s,'global')", self.users["olga"][0])
        for role in ("infrastructure_admin", "ot_admin", "security_admin", "operator", "viewer", "auditor"):
            with self.subTest(role):
                with self.connect() as conn:
                    switch_role(conn, self.users["olga"][0], role)
                for kind, public_id, action in (
                    ("server", place["server"], ARCHIVE),
                    ("server", str(uuid.uuid4()), ARCHIVE),
                    ("administrator", str(self.users["anna"][1]), "administrator.delete"),
                ):
                    refused = self.preview(olga, kind, public_id, action)
                    self.assertEqual((refused.status_code, refused.json()["code"]), (403, "not_permitted"))
                    refused = self.post(
                        OPERATIONS,
                        {
                            "action": action,
                            "object_type": kind,
                            "object_id": public_id,
                            "reason": "Test reason",
                            "include_children": True,
                            "snapshot_hash": "0" * 64,
                        },
                        token=olga,
                    )
                    self.assertEqual((refused.status_code, refused.json()["code"]), (403, "not_permitted"))
                # A Viewer is refused before the operation is even looked up.
                code, status = ("not_permitted", 403) if role == "viewer" else ("not_found", 404)
                for operation in (own, critical):
                    with self.refused(code):
                        self.approve(olga, operation, key)
                    for end in ("cancel", "reject"):
                        self.assertEqual(
                            self.post(
                                f"{OPERATIONS}/{operation}/{end}", {"reason": "not mine"}, token=olga
                            ).status_code,
                            status,
                        )
                self.assertEqual(self.get(OPERATIONS, olga).json()["total"], 0)
        self.assertEqual((self.status(own), self.status(critical)), ("PENDING_APPROVAL", "PENDING_APPROVAL"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_approvals"), 1)

    def test_database_refuses_administrators_by_itself(self):
        """The functions called directly, as a faulty API would do it."""
        place = self.infrastructure()
        operation = self.operation(self.token(), "server", place["server"])
        self.confirm(self.token("olga"))
        session = self.scalar(
            "SELECT s.public_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username='olga'"
        )
        for code, statement, value in (
            ("not_permitted", "SELECT sg_operation_preview(%s,'infrastructure.archive','server',%s)", place["server"]),
            (
                "not_permitted",
                "SELECT sg_operation_create(%s,'infrastructure.archive','server',%s,'Test reason',TRUE,'x')",
                place["server"],
            ),
            ("not_permitted", "SELECT sg_agent_revoke_password(%s,%s)", place["server"]),
            ("not_permitted", "SELECT sg_agent_revoke_begin(%s,%s)", place["server"]),
            ("not_found", "SELECT sg_approval_password(%s,%s)", operation),
            ("not_found", "SELECT sg_operation_close(%s,%s,'CANCELLED','Test reason')", operation),
        ):
            with self.subTest(statement), self.connect_app() as conn, self.refused(code):
                conn.execute(statement, (session, value))

    # -------------------------------------------------------- second person

    def critical(self):
        boss, place = self.token(), self.infrastructure(servers=8)
        return boss, self.operation(boss, "data_center", place["data_center"])

    def test_critical_needs_two_people_and_a_day(self):
        self.add_super()
        boss, operation = self.critical()
        self.assertEqual(self.approve(boss, operation, self.key()), "PENDING_APPROVAL")
        self.assertEqual(self.approve(self.token("anna"), operation, self.key("anna")), "WAITING")
        self.wait_over(operation, 86390)
        self.assertEqual(self.worker.run_once(), {})
        with self.connect_app() as conn, self.refused("waiting"):
            conn.execute("SELECT sg_operation_execute(%s)", (operation,))
        self.wait_over(operation, 11)
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertEqual(self.alive(), (0, 0, 0, 0))

    def test_critical_is_blocked_without_a_second_super_administrator(self):
        boss, place = self.token(), self.infrastructure(servers=8)
        self.add_super("puppet", super_admin_confirmed=False)  # invited and never confirmed: does not count
        self.sql(
            "INSERT INTO admin_invitations (user_id, created_by, token_hash, used_at) VALUES (%s,%s,'t',NOW())",
            self.users["puppet"][0],
            self.users["boss"][0],
        )
        self.add_super("disabled")
        self.sql("UPDATE users SET is_active=FALSE WHERE username='disabled'")
        olga = str(self.users["olga"][1])
        for kind, public_id, action in (
            ("data_center", place["data_center"], ARCHIVE),
            ("administrator", olga, "administrator.promote_super"),
        ):
            self.assertEqual(
                self.preview(boss, kind, public_id, action).json()["preview"]["blockers"], ["no_second_super_admin"]
            )
            refused = self.ask(boss, kind, public_id, action)
            self.assertEqual((refused.status_code, refused.json()["code"]), (409, "no_second_super_admin"))
        # The person concerned is no second person either.
        self.add_super()
        anna = str(self.users["anna"][1])
        self.assertEqual(
            self.ask(boss, "administrator", anna, "administrator.delete").json()["code"], "no_second_super_admin"
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM protected_operations"), 0)
        self.assertEqual(self.ask(boss, "data_center", place["data_center"]).status_code, 200)

    def test_second_person_disappears_while_waiting(self):
        self.add_super()
        boss, operation = self.critical()
        self.approve(boss, operation, self.key())
        self.approve(self.token("anna"), operation, self.key("anna"))
        self.sql("UPDATE users SET is_super_admin=FALSE WHERE username='anna'")
        self.wait_over(operation)
        self.worker.run_once()
        self.assertEqual(self.status(operation), "FAILED:not_permitted")
        self.assertEqual(self.alive(), (1, 1, 1, 8))

    def test_second_person_enters_the_own_password(self):
        self.add_super()
        boss, operation = self.critical()
        anna, anna_key = self.token("anna"), self.key("anna")
        self.confirm(boss)  # in another session, of another person
        with self.refused("confirmation_required"):
            self.approve(anna, operation, anna_key, confirm=False)
        self.approve(boss, operation, self.key())
        self.assertEqual(self.approve(anna, operation, anna_key), "WAITING")
        self.assertEqual(
            self.scalar(
                "SELECT COUNT(DISTINCT s.user_id) FROM operation_approvals a "
                "JOIN sessions s ON s.public_id=a.session_id AND s.user_id=a.user_id"
            ),
            2,
        )

    def test_10_initiator_is_not_the_second_person(self):
        self.add_super()
        boss, operation = self.critical()
        self.approve(boss, operation, self.key())
        with self.refused("same_person"):
            self.approve(boss, operation, self.key(kind="backup"))
        with self.refused("same_person"):  # nor from another session
            self.approve(self.token(), operation, None)
        self.assertEqual(self.status(operation), "PENDING_APPROVAL")

    def test_11_second_person_belongs_to_the_organization(self):
        with self.connect() as conn:
            foreign = conn.execute(
                "INSERT INTO organizations (name, slug) VALUES ('F','foreign') RETURNING id"
            ).fetchone()[0]
        self.add_super("stranger", organization=foreign)
        self.add_super()
        _, operation = self.critical()
        stranger = self.token("stranger")
        with self.refused("not_found"):
            self.approve(stranger, operation, self.key("stranger"))
        self.assertEqual(self.get(f"{OPERATIONS}/{operation}", stranger).status_code, 404)
        self.assertEqual(self.get(OPERATIONS, stranger).json()["total"], 0)
        self.assertEqual(
            self.post(f"{OPERATIONS}/{operation}/reject", {"reason": "foreign"}, token=stranger).status_code, 404
        )

    def test_second_person_is_independent(self):
        self.add_super()
        _, operation = self.critical()
        self.add_super("puppet", super_admin_confirmed=False)
        self.sql(
            "INSERT INTO admin_invitations (user_id, created_by, token_hash, used_at) VALUES (%s,%s,'t',NOW())",
            self.users["puppet"][0],
            self.users["boss"][0],
        )
        with self.refused("approver_not_independent"):
            self.approve(self.token("puppet"), operation, self.key("puppet"))
        # A chain: the puppet invites the next one.
        self.add_super("chain", super_admin_confirmed=False)
        self.sql(
            "INSERT INTO admin_invitations (user_id, created_by, token_hash, used_at) VALUES (%s,%s,'c',NOW())",
            self.users["chain"][0],
            self.users["puppet"][0],
        )
        chain, key = self.token("chain"), self.key("chain")
        with self.refused("approver_not_independent"):
            self.approve(chain, operation, key)
        self.add_super("fresh", super_admin_since="now")
        with self.refused("approver_too_new"):
            self.approve(self.token("fresh"), operation, self.key("fresh"))
        with self.refused("not_found"):
            self.approve(self.token("olga"), operation, self.key("olga"))
        self.sql("SELECT sg_root_appoint_super_admin('chain')")  # root vouches for this person
        self.assertEqual(self.approve(chain, operation, key), "PENDING_APPROVAL")  # the initiator is missing

    def test_second_person_can_reject(self):
        self.add_super()
        boss, operation = self.critical()
        own = self.post(f"{OPERATIONS}/{operation}/reject", {"reason": "myself"}, token=boss)
        self.assertEqual(own.status_code, 403)
        answer = self.post(f"{OPERATIONS}/{operation}/reject", {"reason": "not planned"}, token=self.token("anna"))
        self.assertEqual(answer.json()["operation"]["status"], "REJECTED")
        with self.refused("not_open"):
            self.approve(boss, operation, self.key())

    # ------------------------------------------------------------- execution

    def test_archive_is_complete_and_keeps_history(self):
        place = self.infrastructure()
        self.sql(
            "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)",
            self.users["olga"][0],
            place["ids"]["server_id"],
        )
        operation = self.ready("data_center", place["data_center"])
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertEqual(self.alive(), (0, 0, 0, 0))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM server_telemetry_history"), 2)
        self.assertEqual(
            self.scalar(
                "SELECT COUNT(*) FROM servers WHERE archived_by_operation IS NOT NULL "
                "AND purge_after > NOW() + INTERVAL '89 days'"
            ),
            2,
        )
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM admin_access_grants WHERE user_id=%s", self.users["olga"][0]), 0
        )
        self.assertEqual(
            self.scalar("SELECT result->'removed_grants'->0->>'scope_type' FROM protected_operations"), "server"
        )
        for token in place["tokens"]:
            self.assertEqual(self.post("/api/v1/agents/heartbeat", {}, token=token).status_code, 401)
        self.assertEqual(self.worker.execute(operation), "EXECUTED")  # repeated: nothing happens
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_history WHERE event='executed'"), 1)

    def test_07_change_after_approval_stops_the_operation(self):
        for number, change in enumerate(
            (
                "UPDATE servers SET name='renamed' WHERE id=%(server_id)s",
                "UPDATE servers SET management_ip='10.0.0.9' WHERE id=%(server_id)s",
                "UPDATE servers SET deleted_at=NOW() WHERE id=%(server_id)s",
                "INSERT INTO servers (organization_id, data_center_id, network_zone_id, server_group_id, name) "
                "SELECT organization_id, data_center_id, id, %(server_group_id)s, 'new' FROM network_zones WHERE id=%(network_zone_id)s",
            )
        ):
            with self.subTest(number):
                self.setUp()
                place = self.infrastructure()
                operation = self.ready("server_group", place["server_group"])
                with self.connect() as conn:
                    conn.execute(change, place["ids"])
                self.worker.run_once()
                self.assertEqual(self.status(operation), "FAILED:object_changed")
                self.assertEqual(
                    self.scalar(
                        "SELECT deleted_at IS NULL FROM server_groups WHERE id=%s", place["ids"]["server_group_id"]
                    ),
                    True,
                )

    def test_07_changed_operation_is_not_the_approved_one(self):
        place = self.infrastructure()
        operation = self.ready("server", place["server"])
        self.sql("UPDATE protected_operations SET reason='something else' WHERE public_id=%s", operation)
        self.worker.run_once()
        self.assertEqual(self.status(operation), "FAILED:approval_invalid")

    def test_heartbeats_do_not_disturb_an_operation(self):
        place = self.infrastructure()
        operation = self.ready("server_group", place["server_group"])
        self.assertEqual(self.post("/api/v1/agents/heartbeat", {}, token=place["tokens"][0]).status_code, 200)
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})

    def test_rights_are_checked_again(self):
        self.add_super()
        place = self.infrastructure()
        operation = self.ready("server", place["server"], name="anna")
        self.sql("UPDATE users SET is_super_admin=FALSE WHERE username='anna'")
        self.assertEqual(self.worker.run_once(), {operation: "FAILED"})
        with self.connect() as conn:  # the database comes to the same result by itself
            conn.execute("UPDATE protected_operations SET status='WAITING', last_error=NULL")
        with self.connect_app() as conn:
            conn.execute("SELECT sg_operation_execute(%s)", (operation,))
        self.assertEqual(self.status(operation), "FAILED:not_permitted")

    def test_objects_of_another_organization_do_not_exist(self):
        with self.connect() as conn:
            foreign = conn.execute(
                "INSERT INTO organizations (name, slug) VALUES ('F','foreign') RETURNING id"
            ).fetchone()[0]
        _, server = self.tree(foreign)
        boss = self.token()
        self.assertEqual(self.preview(boss, "server", server).status_code, 404)
        self.assertEqual(self.preview(boss, "server", str(uuid.uuid4())).status_code, 404)
        self.confirm(boss)
        self.assertEqual(self.revoke_agent(boss, server, self.key()).status_code, 404)
        self.sql("DELETE FROM server_agents")
        self.sql("DELETE FROM servers WHERE public_id=%s", server)
        self.sql("DELETE FROM network_zones WHERE organization_id=%s", foreign)
        self.sql("DELETE FROM data_centers WHERE organization_id=%s", foreign)

    def test_14_parallel_requests(self):
        boss, place = self.token(), self.infrastructure()
        answers = self.parallel(lambda: self.ask(boss, "server", place["server"]).status_code, 4)
        self.assertEqual(sorted(answers), [200, 409, 409, 409])
        operation = str(self.scalar("SELECT public_id FROM protected_operations"))
        self.approve(boss, operation, self.key())
        self.wait_over(operation, 301)
        self.assertEqual(self.parallel(lambda: self.worker.execute(operation), 4), ["EXECUTED"] * 4)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_history WHERE event='executed'"), 1)

    @staticmethod
    def parallel(call, count):
        results, barrier = [], threading.Barrier(count)

        def run():
            barrier.wait()
            results.append(call())

        threads = [threading.Thread(target=run) for _ in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        return results

    def test_object_cannot_be_added_while_its_parent_is_archived(self):
        boss, place = self.token(), self.infrastructure(servers=0)
        operation = self.ready("server_group", place["server_group"])
        results = []
        ids = {k: v for k, v in place["ids"].items()}
        with self.connect_app() as conn:
            conn.execute("SELECT sg_operation_execute(%s)", (operation,))  # not committed yet
            thread = threading.Thread(
                target=lambda: results.append(
                    self.post(
                        "/api/v1/infrastructure/servers",
                        {
                            **ids,
                            "name": "late",
                            "management_url": "https://x",
                            "public_ip": "8.8.8.8",
                            "management_username": "u",
                        },
                        token=boss,
                    )
                )
            )
            thread.start()
            thread.join(1)
            self.assertEqual(results, [])  # it waits
        thread.join(10)
        self.assertEqual((results[0].status_code, results[0].json()["code"]), (409, "parent_archived"))
        self.assertEqual(self.alive()[2:], (0, 0))

    def test_15_cancelled_operation_changes_nothing(self):
        boss, place = self.token(), self.infrastructure()
        operation = self.operation(boss, "data_center", place["data_center"])
        self.approve(boss, operation, self.key())
        answer = self.post(f"{OPERATIONS}/{operation}/cancel", {"reason": "a mistake"}, token=boss)
        self.assertEqual(answer.json()["operation"]["status"], "CANCELLED")
        self.wait_over(operation, 301)
        self.assertEqual(self.worker.run_once(), {})
        self.assertEqual(self.worker.execute(operation), "CANCELLED")
        self.assertEqual(self.alive(), (1, 1, 1, 2))

    def test_16_waiting_survives_a_restart(self):
        from protected_operations import OperationWorker

        boss, place = self.token(), self.infrastructure()
        operation = self.operation(boss, "server", place["server"])
        self.approve(boss, operation, self.key())
        self.assertEqual(OperationWorker(self.connect_app).run_once(), {})
        self.assertEqual(self.status(operation), "WAITING")
        self.wait_over(operation, 301)
        self.assertEqual(OperationWorker(self.connect_app).run_once(), {operation: "EXECUTED"})

    def test_17_interrupted_execution_leaves_nothing_half_done(self):
        import psycopg

        place = self.infrastructure()
        operation = self.ready("data_center", place["data_center"])
        conn = self.connect_app()
        self.assertEqual(conn.execute("SELECT sg_operation_execute(%s)", (operation,)).fetchone()[0], "EXECUTED")
        self.sql("SELECT pg_terminate_backend(%s)", conn.info.backend_pid)  # Central dies before the commit
        with self.assertRaises(psycopg.OperationalError):
            conn.execute("COMMIT")
        conn.close()
        self.assertEqual((self.status(operation), self.alive()), ("WAITING", (1, 1, 1, 2)))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_history WHERE event='executed'"), 0)
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertEqual(self.alive(), (0, 0, 0, 0))

    def test_17_error_in_the_middle_undoes_everything(self):
        place = self.infrastructure()
        operation = self.ready("data_center", place["data_center"])
        self.sql("""CREATE FUNCTION test_failure() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'disk full'; END $$""")
        self.sql(
            "CREATE TRIGGER test_failure BEFORE UPDATE ON data_centers FOR EACH ROW EXECUTE FUNCTION test_failure()"
        )
        try:  # servers, groups and networks are already changed when this fails
            self.assertEqual(self.worker.run_once(), {operation: "WAITING"})
            self.assertEqual(self.alive(), (1, 1, 1, 2))
            self.assertEqual(self.post("/api/v1/agents/heartbeat", {}, token=place["tokens"][0]).status_code, 200)
        finally:
            self.sql("DROP FUNCTION test_failure CASCADE")
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})

    def test_18_expired_operations(self):
        boss, place = self.token(), self.infrastructure()
        late = self.operation(boss, "data_center", place["data_center"])
        self.sql("UPDATE protected_operations SET approve_before=NOW()")
        with self.refused("not_open"):
            self.approve(boss, late, self.key())
        self.worker.run_once()
        self.assertEqual(self.status(late), "EXPIRED")
        self.sql("UPDATE security_keys SET revoked_at=NOW()")
        missed = self.ready("server", place["server"])
        self.sql("UPDATE protected_operations SET execute_before=NOW() WHERE public_id=%s", missed)
        self.assertEqual(self.worker.execute(missed), "EXPIRED")
        self.assertEqual(self.alive(), (1, 1, 1, 2))

    def test_execution_can_be_stopped(self):
        self.assertIn("execution_enabled BOOLEAN NOT NULL DEFAULT TRUE", SCHEMA.read_text(encoding="utf-8"))
        place = self.infrastructure()
        operation = self.ready("server", place["server"])
        self.sql("UPDATE protected_settings SET execution_enabled=FALSE")
        self.assertEqual(self.worker.run_once(), {})
        with self.connect_app() as conn, self.refused("execution_disabled"):
            conn.execute("SELECT sg_operation_execute(%s)", (operation,))
        self.assertEqual(self.status(operation), "WAITING")

    # -------------------------------------------------------- administrators

    def test_administrators(self):
        olga = str(self.users["olga"][1])
        token = self.token("olga")
        operation = self.ready("administrator", olga, "administrator.grant_global")
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertEqual(
            self.scalar("SELECT scope_type FROM admin_access_grants WHERE user_id=%s", self.users["olga"][0]), "global"
        )
        self.sql("UPDATE security_keys SET revoked_at=NOW()")
        operation = self.ready("administrator", olga, "administrator.delete")
        self.assertTrue(self.works(token))
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertFalse(self.works(token))
        self.assertEqual(self.login("olga").status_code, 401)

    def test_super_administrators(self):
        self.add_super()
        boss, anna = self.token(), self.token("anna")
        keys = {name: self.key(name) for name in ("boss", "anna")}
        answer = self.ask(boss, "administrator", str(self.users["boss"][1]), "administrator.delete")
        self.assertEqual(answer.json()["code"], "own_account")

        promotion = self.operation(boss, "administrator", str(self.users["olga"][1]), "administrator.promote_super")
        self.approve(boss, promotion, keys["boss"])
        self.approve(anna, promotion, keys["anna"])
        self.wait_over(promotion)
        self.assertEqual(self.worker.run_once(), {promotion: "EXECUTED"})
        self.assertEqual(self.login("olga").json()["administrator"]["role"], "super_admin")

        deletion = self.operation(boss, "administrator", str(self.users["anna"][1]), "administrator.delete")
        self.assertEqual(self.get(f"{OPERATIONS}/{deletion}", boss).json()["operation"]["level"], "CRITICAL")
        with self.refused("not_permitted"):  # nobody approves their own deletion
            self.approve(anna, deletion, keys["anna"])
        with self.refused("approver_too_new"):
            self.approve(self.token("olga"), deletion, self.key("olga"))

    def test_root_appoints_the_second_super_administrator(self):
        import psycopg

        with self.connect_app() as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT sg_root_appoint_super_admin('olga')")
        self.sql("SELECT sg_root_appoint_super_admin('olga')")
        self.assertEqual(self.login("olga").json()["administrator"]["is_super_admin"], True)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='root.super_admin_appointed'"), 1)

    def test_first_super_administrator_only_once(self):
        with self.connect_app() as conn, self.refused("super_admin_exists"):
            conn.execute("SELECT * FROM sg_bootstrap_super_admin('x','x@example.com','A','B','hash')")
        self.sql("DELETE FROM organization_members")
        with self.connect() as conn:  # history since 1.10.0: only the owner, without its rules
            conn.execute("ALTER TABLE user_roles DISABLE TRIGGER USER")
            conn.execute("DELETE FROM user_roles")
            conn.execute("ALTER TABLE user_roles ENABLE TRIGGER USER")
        self.sql("DELETE FROM users")
        with self.connect_app() as conn:
            self.assertEqual(
                len(
                    conn.execute(
                        "SELECT * FROM sg_bootstrap_super_admin('x','x@example.com','A','B','hash')"
                    ).fetchone()
                ),
                2,
            )

    # ------------------------------------------------------- rights in PostgreSQL

    def test_api_role_has_no_way_around(self):
        import psycopg

        place = self.infrastructure()
        operation = self.ready("server", place["server"])
        self.sql("UPDATE protected_operations SET execute_after=NOW() + INTERVAL '1 minute'")
        boss = self.users["boss"][0]
        for statement in (
            "DELETE FROM servers",
            "DELETE FROM server_groups",
            "DELETE FROM network_zones",
            "DELETE FROM data_centers",
            "DELETE FROM organizations",
            "DELETE FROM users",
            "DELETE FROM server_agents",
            "TRUNCATE servers CASCADE",
            "UPDATE servers SET deleted_at=NOW()",
            "UPDATE server_groups SET deleted_at=NOW()",
            "UPDATE network_zones SET deleted_at=NOW()",
            "UPDATE data_centers SET deleted_at=NOW()",
            "UPDATE organizations SET deleted_at=NOW()",
            "UPDATE users SET deleted_at=NOW()",
            "UPDATE servers SET server_group_id=NULL",
            "UPDATE organization_members SET is_owner=FALSE",
            "UPDATE users SET is_active=FALSE",
            "UPDATE users SET is_super_admin=TRUE",
            "UPDATE users SET super_admin_since='2000-01-01'",
            "UPDATE admin_invitations SET created_by=1",
            "INSERT INTO users (username, email, password_hash, is_super_admin) VALUES ('p','p','p',TRUE)",
            "DELETE FROM server_telemetry_history",
            "DELETE FROM server_agent_heartbeats",
            "UPDATE audit_logs SET action='x'",
            "DELETE FROM audit_logs",
            "TRUNCATE audit_logs",
            "INSERT INTO audit_logs (action, resource_type) VALUES ('forged','x')",
            "UPDATE operation_history SET event='x'",
            "DELETE FROM operation_history",
            "INSERT INTO operation_history (operation_id, event) VALUES (1,'executed')",
            "DELETE FROM security_events",
            "UPDATE security_events SET title='x'",
            "UPDATE protected_operations SET status='WAITING', execute_after=NOW()",
            "DELETE FROM protected_operations",
            "INSERT INTO operation_approvals (operation_id, part, user_id, key_id, assertion_id, operation_hash) VALUES (1,'second',1,1,1,'x')",
            f"INSERT INTO security_keys (user_id, kind, aaguid, credential_id, public_key) VALUES ({boss},'backup','{self.MODEL}','x','x')",
            "UPDATE security_keys SET confirmed_at=NOW(), vouched=TRUE",
            "DELETE FROM security_keys",
            f"INSERT INTO security_key_models (aaguid, name, roots) VALUES ('{uuid.uuid4()}','x','{{x}}')",
            "UPDATE security_key_models SET disabled_at=NULL",
            "UPDATE security_challenges SET used_at=NULL",
            "UPDATE security_assertions SET signature='x'",
            "DELETE FROM security_assertions",
            "SELECT sg_root_confirm_key(gen_random_uuid())",
            "SELECT sg_assertion_accept(c, 'x', 'x', 'x', 'x') FROM security_challenges c",
            "SELECT sg_audit_security_key('confirmed', 1, gen_random_uuid(), 'success', '{}')",
            "UPDATE security_keys SET revoked_at=NULL",
            "UPDATE protected_settings SET execution_enabled=TRUE",
            "UPDATE protected_settings SET keys_required=FALSE",
            "SELECT sg_take_password(gen_random_uuid())",
            "SELECT sg_approval_record(o, 'second', 1, gen_random_uuid(), NULL, NULL) FROM protected_operations o",
            "SELECT sg_agent_revoke_now(1, gen_random_uuid(), 'password')",
            "UPDATE operation_policies SET wait_seconds=0",
            "UPDATE retention_policies SET keep_days=30",
            "SELECT sg_archive_objects(o) FROM protected_operations o",
            "SELECT sg_change_administrator(o) FROM protected_operations o",
            "SELECT sg_audit_operation(1, gen_random_uuid(), 1, 'x', 1, NULL, 'success', '{}')",
            "ALTER TABLE audit_logs DISABLE TRIGGER ALL",
            "DROP TABLE servers",
            "CREATE TABLE public.x (id int)",
            "CREATE OR REPLACE FUNCTION sg_is_super(p_user BIGINT) RETURNS BOOLEAN LANGUAGE sql AS 'SELECT TRUE'",
            "SET ROLE serverguard_owner",
            "SET ROLE serverguard_audit",
            "SET session_replication_role=replica",
        ):
            with (
                self.subTest(statement),
                self.connect_app() as conn,
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
            ):
                conn.execute(statement)
        for statement in (
            f"INSERT INTO admin_access_grants (user_id, scope_type) VALUES ({self.users['olga'][0]},'global')",
            f"INSERT INTO user_roles (user_id, role_id) SELECT {self.users['olga'][0]}, id FROM roles WHERE code='super_admin'",
        ):
            with self.subTest(statement), self.connect_app() as conn, self.refused("protected_operation_required"):
                conn.execute(statement)
        with (
            self.connect_app() as conn,
            self.assertRaisesRegex(psycopg.errors.RaiseException, "written by the database"),
        ):
            conn.execute("SELECT sg_audit(1,'operation.executed','x','x','success','{}')")
        with (
            self.connect_app() as conn,
            self.assertRaisesRegex(psycopg.errors.RaiseException, "written by the database"),
        ):
            conn.execute("SELECT sg_audit(1,'security_key.confirmed','x','x','success','{}')")
        with self.connect_app() as conn, self.refused("waiting"):
            conn.execute("SELECT sg_operation_execute(%s)", (operation,))

    def test_temporary_tables_do_not_deceive_the_functions(self):
        place = self.infrastructure()
        operation = self.ready("server", place["server"])
        self.sql("UPDATE protected_settings SET execution_enabled=FALSE")
        with self.connect_app() as conn:
            conn.execute(
                "CREATE TEMP TABLE protected_settings (only_row bool, execution_enabled bool, mass_limit int, archive_days int)"
            )
            conn.execute("INSERT INTO pg_temp.protected_settings VALUES (TRUE, TRUE, 10, 90)")
            with self.refused("execution_disabled"):
                conn.execute("SELECT sg_operation_execute(%s)", (operation,))

    def test_audit_is_final_even_for_the_owner(self):
        import psycopg

        self.token()
        self.sql("SELECT sg_audit(NULL,'test','x','x','success','{}')")
        for statement in ("UPDATE audit_logs SET action='x'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"):
            with (
                self.subTest(statement),
                self.assertRaises(psycopg.errors.RaiseException),
                self.connect() as conn,
            ):
                conn.execute("SET ROLE serverguard_audit")
                conn.execute(statement)

    def test_policy_cannot_go_below_the_minimum(self):
        import psycopg

        for change in (
            "wait_seconds=60 WHERE action='infrastructure.archive'",
            "needs_key=FALSE WHERE level='CRITICAL'",
            "needs_second=FALSE WHERE level='CRITICAL'",
            "wait_seconds=3600 WHERE level='CRITICAL'",
        ):
            with self.subTest(change), self.assertRaises(psycopg.errors.CheckViolation):
                self.sql("UPDATE operation_policies SET " + change)

    def test_routes_belong_to_known_actions(self):
        from operation_policy import ROUTES, route_action

        with self.connect() as conn:
            known = dict(
                conn.execute("SELECT action, implemented AND needs_password FROM operation_policies").fetchall()
            )
        self.assertTrue(all(known[action] for _, action in ROUTES))
        self.assertEqual(route_action("POST", "/api/v1/infrastructure/servers/x/agent/revoke/"), "agent.revoke")
        self.assertIsNone(route_action("GET", "/api/v1/infrastructure/servers/x/agent"))

    # ----------------------------------------------------- journal, notifications

    def test_history_and_notifications(self):
        import notifications

        self.add_super()
        place = self.infrastructure()
        self.sql(
            """INSERT INTO notification_preferences (user_id, settings) VALUES (%s,'{"in_app": false, "push": false}')
                 ON CONFLICT (user_id) DO UPDATE SET settings=EXCLUDED.settings""",
            self.users["boss"][0],
        )
        operation = self.ready("server", place["server"], name="anna")
        self.worker.run_once()
        shown = self.get(f"{OPERATIONS}/{operation}", self.token("anna")).json()["operation"]
        self.assertEqual(
            [h["event"] for h in shown["history"]], ["created", "approved", "waiting", "reminder", "executed"]
        )
        method = "security_key" if self.KEYS else "password"
        self.assertEqual(
            [(a["part"], a["username"], a["method"]) for a in shown["approvals"]], [("initiator", "anna", method)]
        )
        self.assertEqual((shown["needs_key"], shown["history"][1]["details"]["method"]), (self.KEYS, method))
        self.assertEqual(
            self.scalar(
                "SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'operation.%%' AND resource_id=%s", operation
            ),
            5,
        )

        worker = notifications.Worker(self.connect_app)
        worker.run_once()
        worker.run_once()
        for name in ("boss", "anna"):
            found = self.get("/api/v1/notifications", self.token(name)).json()["notifications"]
            kinds = {item["event_type"] for item in found}
            self.assertTrue({"operation_created", "operation_waiting", "operation_executed"} <= kinds, (name, kinds))
            pushed = self.post("/api/v1/notifications/push", token=self.token(name)).json()["messages"]
            self.assertTrue(any(item["event_type"] == "operation_executed" for item in pushed), name)

    def test_retention_is_separate(self):
        place = self.infrastructure()
        with self.connect_app() as conn:
            self.assertEqual(conn.execute("SELECT sg_apply_retention()").fetchone()[0], 0)  # nothing is old
        self.sql(
            "UPDATE server_telemetry_history SET received_at=NOW() - INTERVAL '8 days' WHERE server_id=%s",
            place["ids"]["server_id"],
        )
        with self.connect_app() as conn:
            self.assertEqual(conn.execute("SELECT sg_apply_retention()").fetchone()[0], 1)
        # The archived or running object stays, only its old records go.
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM servers WHERE id=%s", place["ids"]["server_id"]), 1)


class WithKeysTest(ProtectedOperationsTest):
    """All of it once more with security keys being required."""

    KEYS = True

    def test_08_revoked_and_foreign_keys(self):
        boss, place = self.token(), self.infrastructure()
        operation, key, foreign = self.operation(boss, "server", place["server"]), self.key(), self.key("olga")
        with self.refused("signature_invalid"):  # the key of somebody else
            self.approve(boss, operation, foreign)
        self.assertEqual(self.approve(boss, operation, key), "WAITING")
        self.wait_over(operation, 301)
        self.sql("UPDATE security_keys SET revoked_at=NOW() WHERE id=%s", key.id)  # lost while waiting
        self.worker.run_once()
        self.assertEqual(self.status(operation), "FAILED:security_key_invalid")
        self.assertEqual(self.alive(), (1, 1, 1, 2))

    def test_one_primary_and_one_backup_key(self):
        import psycopg

        self.key()
        self.key(kind="backup")
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.key()

    def test_key_of_the_second_person(self):
        self.add_super()
        _, operation = self.critical()
        self.add_super("newkey")
        with self.refused("security_key_too_new"):
            self.approve(self.token("newkey"), operation, self.key("newkey", age="1 hour"))
        self.add_super("stolen")  # an account whose key the initiator could have confirmed
        with self.refused("security_key_not_vouched"):
            self.approve(self.token("stolen"), operation, self.key("stolen", vouched=False))


class PasswordOnlyTest(ProtectedOperationsTest):
    """What is special as long as keys are not required."""

    def test_password_is_used_up_by_an_approval(self):
        boss = self.token()
        first, second = (self.operation(boss, "server", self.infrastructure()["server"]) for _ in range(2))
        self.confirm(boss)
        self.assertEqual(self.approve(boss, first, None, confirm=False), "WAITING")
        with self.refused("confirmation_required"):
            self.approve(boss, second, None, confirm=False)
        self.assertEqual(self.approve(boss, second, None), "WAITING")

    def test_one_password_gives_one_approval_in_parallel(self):
        boss = self.token()
        waiting = [self.operation(boss, "server", self.infrastructure()["server"]) for _ in range(4)]
        self.confirm(boss)
        answers = self.parallel(lambda: self.post(f"{OPERATIONS}/{waiting.pop()}/approve", token=boss).status_code, 4)
        self.assertEqual(sorted(answers), [200, 403, 403, 403])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_approvals"), 1)

    def test_refused_approval_does_not_count(self):
        self.add_super("fresh", super_admin_since="now")
        self.add_super()
        _, operation = self.critical()
        with self.refused("approver_too_new"):
            self.approve(self.token("fresh"), operation, None)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_approvals"), 0)

    def test_requiring_keys_ends_approvals_with_the_password(self):
        operation = self.ready("server", self.infrastructure()["server"])
        boss, other = self.token(), self.infrastructure()
        pending = self.operation(boss, "server", other["server"])
        self.sql("UPDATE protected_settings SET keys_required=TRUE")
        self.worker.run_once()
        self.assertEqual(self.status(operation), "FAILED:security_key_required")
        with self.refused("security_key_required"):
            self.approve(boss, pending, None)
        self.confirm(boss)
        refused = self.revoke_agent(boss, other["server"])
        self.assertEqual((refused.status_code, refused.json()["code"]), (403, "security_key_required"))
        self.assertEqual(self.alive(), (2, 2, 2, 4))

    def test_no_key_is_stored_for_a_password(self):
        import psycopg

        self.ready("server", self.infrastructure()["server"])
        self.assertEqual(
            self.scalar("SELECT method || (key_id IS NULL AND assertion_id IS NULL)::text FROM operation_approvals"),
            "passwordtrue",
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_keys"), 0)
        with self.assertRaises(psycopg.errors.CheckViolation):  # nobody can claim a key that was not there
            self.sql("UPDATE operation_approvals SET method='security_key'")


def load_tests(loader, suite, pattern):
    """PasswordOnlyTest has the tests of its base class too: not a second time."""
    own = [PasswordOnlyTest(name) for name in vars(PasswordOnlyTest) if name.startswith("test_")]
    return unittest.TestSuite(
        [*(loader.loadTestsFromTestCase(case) for case in (ProtectedOperationsTest, WithKeysTest, MigrationTest)), *own]
    )


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class MigrationTest(unittest.TestCase):
    """1.6.0 -> 1.7.0 -> 1.6.0 -> 1.7.0 on a database that belongs to the API, as before."""

    def test_schema_and_migration_are_the_same(self):
        migration = (INSTALLER / "fastapi/migration_1.7.0_protected_operations.sql").read_text(encoding="utf-8")
        self.assertIn(migration[migration.index("DO $$") :], SCHEMA.read_text(encoding="utf-8"))
        roles = (INSTALLER / "fastapi/migration_1.10.0_roles.sql").read_text(encoding="utf-8")
        self.assertIn(roles.rstrip(), SCHEMA.read_text(encoding="utf-8"))
        relay = (INSTALLER / "fastapi/migration_1.11.0_agent_relay.sql").read_text(encoding="utf-8")
        self.assertIn(relay.rstrip(), SCHEMA.read_text(encoding="utf-8"))
        cleanup = (INSTALLER / "fastapi/migration_1.12.0_relay_v1_removed.sql").read_text(encoding="utf-8")
        self.assertIn(cleanup.rstrip(), SCHEMA.read_text(encoding="utf-8"))

    def test_upgrade_check_and_rollback(self):
        import sys
        import tempfile
        from pathlib import Path

        import psycopg

        sys.path.insert(0, str(INSTALLER / "fastapi"))
        import migrate

        database = create_database(type(self))
        schema = SCHEMA.read_text(encoding="utf-8")
        old = schema[
            : schema.index(
                "-- ============================================================================\n-- Protected operations and database roles"
            )
        ]

        def connect(user="postgres"):
            return psycopg.connect(DSN, dbname=database, user=user)

        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"ALTER DATABASE {database} OWNER TO serverguard_app")
        with connect() as conn:
            conn.execute("ALTER SCHEMA public OWNER TO serverguard_app")
        with connect("serverguard_app") as conn:
            conn.execute(old + "\nCOMMIT;")
            conn.execute("""INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status)
                         VALUES ('boss','b@example.com','x',TRUE,TRUE,'active')""")
            conn.execute("INSERT INTO audit_logs (action, resource_type) VALUES ('old','x')")
            # Collected before the retention of 1.9.0 existed.
            for kind, severity in (("port_closed", "info"), ("reverse_shell", "critical")):
                conn.execute(
                    """INSERT INTO security_events (event_type, severity, title, occurred_at)
                       VALUES (%s,%s,'old',NOW() - INTERVAL '30 days')""",
                    (kind, severity),
                )
            server = conn.execute("""WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O','o') RETURNING id),
                d AS (INSERT INTO data_centers (organization_id, name) SELECT id,'D' FROM o RETURNING id, organization_id),
                z AS (INSERT INTO network_zones (organization_id, data_center_id, name)
                      SELECT organization_id, id, 'Z' FROM d RETURNING id, organization_id, data_center_id)
                INSERT INTO servers (organization_id, data_center_id, network_zone_id, name)
                SELECT organization_id, data_center_id, id, 'S' FROM z RETURNING id""").fetchone()[0]
            for _ in range(2):
                conn.execute(
                    """INSERT INTO server_telemetry_history (server_id, collected_at, telemetry)
                       VALUES (%s,'2026-01-01','{}')""",
                    (server,),
                )

        def state():
            with connect() as conn:
                return conn.execute("""SELECT relname, pg_get_userbyid(relowner), relacl::text FROM pg_class
                                    WHERE relnamespace='public'::regnamespace AND relkind='r' ORDER BY 1""").fetchall()

        before = state()
        connection = connect()  # migrate.py --check
        with connection.cursor() as cur:
            self.assertEqual(migrate.apply(cur), ["1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.12.0"])
        migrate.self_check(connection)
        connection.rollback()
        connection.close()
        self.assertEqual(state(), before)

        with connect() as conn, conn.cursor() as cur:
            migrate.apply(cur, up_to="1.9.0")
        with connect() as conn:  # the old routine event goes, the important one stays
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM server_telemetry_history").fetchone()[0], 1)
            conn.execute("SELECT sg_apply_retention()")
            left = conn.execute("SELECT event_type FROM security_events WHERE title='old'").fetchall()
            self.assertEqual(left, [("reverse_shell",)])
        with connect("serverguard_app") as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM audit_logs")
        with connect() as conn, conn.cursor() as cur:
            self.assertEqual(migrate.apply(cur, up_to="1.9.0"), [])

        with tempfile.TemporaryDirectory() as directory:
            export = Path(directory) / "operations.json"
            with connect() as conn, conn.cursor() as cur:
                migrate.roll_back(cur, export)
            self.assertEqual(
                set(json.loads(export.read_text(encoding="utf-8"))),
                {
                    "protected_operations",
                    "operation_approvals",
                    "operation_history",
                    "security_keys",
                    "security_key_models",
                    "security_assertions",
                    "protected_settings",
                },
            )
        after = state()
        self.assertEqual([row[:2] for row in after], [row[:2] for row in before])
        with connect("serverguard_app") as conn:  # works as before
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='old'").fetchone()[0], 1)
            conn.execute("UPDATE data_centers SET deleted_at=NOW()")
            conn.execute("CREATE TABLE later (id int)")
            conn.rollback()
        with connect() as conn, conn.cursor() as cur:
            self.assertEqual(migrate.apply(cur), ["1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.12.0"])
        with connect() as conn, conn.cursor() as cur, self.assertRaises(RuntimeError):  # 1.10.0 keeps its records
            migrate.roll_back(cur, Path(tempfile.mkdtemp()) / "operations.json")


if __name__ == "__main__":
    unittest.main()
