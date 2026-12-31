"""Central for tests: the real API and a real PostgreSQL database."""

import hashlib
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from tests import tls

DSN = os.environ.get("SERVERGUARD_TEST_DSN")
INSTALLER = Path(__file__).resolve().parent.parent
SCHEMA = INSTALLER / "modules/postgresql/schema.sql"
PASSWORD = "correct horse battery"
DEVICE = {"name": "LAPTOP", "operating_system": "Windows 11", "client_version": "1.1.0"}


def switch_role(conn, user_id: int, code: str, expires: str | None = None, starts: str | None = None) -> None:
    """Give a person one role in place of the ones they have: the old ones are
    revoked (assignments are history since 1.10.0, never changed).

    ``expires`` and ``starts`` are intervals from now, such as '-1 minute'."""
    conn.execute(
        "UPDATE user_roles SET revoked_at=NOW(), revoke_reason='test' WHERE user_id=%s AND revoked_at IS NULL",
        (user_id,),
    )
    conn.execute(
        """INSERT INTO user_roles (user_id, role_id, assigned_at, starts_at, expires_at, reason)
           SELECT %(user)s, id, NOW() - INTERVAL '7 days', NOW() + %(starts)s::interval, NOW() + %(expires)s::interval,
                  'test' FROM roles WHERE code=%(code)s AND organization_id IS NULL""",
        {"user": user_id, "code": code, "expires": expires, "starts": starts},
    )


def create_database(test_class) -> str:
    """An empty database that disappears with the class, and the role of the API."""
    import psycopg

    name = "sg_test_" + uuid.uuid4().hex[:8]
    with psycopg.connect(DSN, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='serverguard_app'").fetchone():
            conn.execute("CREATE ROLE serverguard_app LOGIN PASSWORD 'unused'")
        conn.execute(f"CREATE DATABASE {name}")

    def drop():
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {name} WITH (FORCE)")

    test_class.addClassCleanup(drop)
    return name


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class CentralTest(unittest.TestCase):
    """The whole API on its own database. The API connects as serverguard_app,
    ``connect`` of the tests as superuser."""

    MODEL = uuid.UUID("5e7f0000-0000-4000-8000-000000000001")
    # Since 1.19.0 the six roles of 1.10.0 besides Super Administrator and Viewer
    # are retired (archived). The access decision does not depend on role codes,
    # so most tests still use them as ready permission sets: taken out of the
    # archive they are custom roles with the same permissions and domains. A test
    # of the real state of 1.19.0 sets this to False.
    RETIRED_ROLES_AS_CUSTOM = True
    RETIRED_ROLES = ("security_admin", "infrastructure_admin", "ot_admin", "operator", "maintenance_support", "auditor")

    @classmethod
    def setUpClass(cls):
        import psycopg
        from fastapi.testclient import TestClient
        from psycopg.conninfo import conninfo_to_dict

        sys.path.insert(0, str(INSTALLER / "fastapi"))
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name)
        os.environ["SERVERGUARD_LOG_DIR"] = str(cls.root / "logs")
        import auth_api

        auth_api.audit.session_dir = None  # the folder of the previous class is gone

        database = create_database(cls)

        certificate, _, cls.pin = tls.create(cls.root / "tls")
        settings = conninfo_to_dict(DSN)
        config = cls.root / "database.env"
        config.write_text(
            "\n".join(
                [
                    f"SERVERGUARD_DB_HOST={settings.get('host', '127.0.0.1')}",
                    f"SERVERGUARD_DB_PORT={settings.get('port', 5432)}",
                    f"SERVERGUARD_DB_NAME={database}",
                    "SERVERGUARD_DB_USER=serverguard_app",
                    f"SERVERGUARD_DB_PASSWORD={settings.get('password') or 'unused'}",
                    "SERVERGUARD_AUTH_SECRET=" + "s" * 48,
                    "SERVERGUARD_PUBLIC_API_URL=https://127.0.0.1:8000",
                    f"SERVERGUARD_TLS_CERT_FILE={certificate}",
                ]
            ),
            encoding="utf-8",
        )
        auth_api.CONFIG_FILE = config
        cls.certificate = certificate
        cls.api = auth_api
        cls.connect = staticmethod(lambda: psycopg.connect(DSN, dbname=database))
        cls.connect_app = staticmethod(auth_api.get_database_connection)
        with cls.connect() as conn:
            conn.execute(SCHEMA.read_text(encoding="utf-8"))
            if cls.RETIRED_ROLES_AS_CUSTOM:
                conn.execute("""UPDATE roles SET archived_at=NULL, archived_by=NULL, archive_reason=NULL
                                WHERE organization_id IS NULL AND code = ANY(%s)""", (list(cls.RETIRED_ROLES),))
        cls.hash = auth_api.password_hasher.hash(PASSWORD)
        from tests.authenticator import Manufacturer

        cls.manufacturer = Manufacturer()
        cls.client = TestClient(auth_api.app, client=("127.0.0.1", 50000))

    def setUp(self):
        from tests.authenticator import der

        with self.connect() as conn:
            protected = ("audit_logs", "operation_history", "security_assertions", "user_roles",
                         "security_incidents", "security_incident_events", "maintenance_tasks",
                         "maintenance_task_events", "security_policies", "security_policy_versions")
            for table in protected:  # only a superuser or the owner can do this
                conn.execute(f"ALTER TABLE {table} DISABLE TRIGGER USER")
            conn.execute("""TRUNCATE protected_operations, operation_history, security_keys, security_assertions,
                         security_challenges, security_key_models, sessions, session_refresh_tokens, login_attempts, idempotency_keys,
                         security_events, server_agents, server_agent_enrollment_tokens, servers,
                         admin_access_grants, user_roles, admin_invitations, audit_logs,
                         security_incidents, security_incident_events, security_incident_links, maintenance_tasks,
                         maintenance_task_events, security_policies, security_policy_versions CASCADE""")
            for table in protected:
                conn.execute(f"ALTER TABLE {table} ENABLE TRIGGER USER")
            conn.execute("UPDATE protected_settings SET keys_required=FALSE")  # as after the installation
            conn.execute("DELETE FROM organization_members")
            conn.execute("DELETE FROM organizations WHERE slug='foreign'")
            conn.execute("DELETE FROM users")
            self.users = {}
            for name, is_super in (("boss", True), ("olga", False)):
                self.users[name] = conn.execute(
                    """INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status)
                    VALUES (%s,%s,%s,%s,TRUE,'active') RETURNING id, public_id""",
                    (name, name + "@example.com", self.hash, is_super),
                ).fetchone()
            conn.execute(
                "INSERT INTO user_roles (user_id, role_id) SELECT %s, id FROM roles WHERE code=%s",
                (self.users["olga"][0], "infrastructure_admin" if self.RETIRED_ROLES_AS_CUSTOM else "viewer"),
            )

            conn.execute(
                "INSERT INTO security_key_models (aaguid, name, roots) VALUES (%s,'Test key',%s)",
                (self.MODEL, [der(self.manufacturer.root)]),
            )
            conn.execute("UPDATE users SET super_admin_since=NOW() - INTERVAL '1 year' WHERE is_super_admin")
            conn.execute("SELECT sg_ensure_organization()")  # as the start of the API does

    # ------------------------------------------------------------------ help

    def scalar(self, sql, *parameters):
        with self.connect() as conn:
            return conn.execute(sql, parameters).fetchone()[0]

    def post(self, path, body=None, token=None, key=None, ip="203.0.113.7", **headers):
        headers = {"X-Real-IP": ip, **headers}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key:
            headers["Idempotency-Key"] = key
        return self.client.post(path, json=body if body is not None else {}, headers=headers)

    def get(self, path, token):
        return self.client.get(path, headers={"Authorization": "Bearer " + token})

    def login(self, name="boss", password=PASSWORD, device=DEVICE, ip="203.0.113.7"):
        body = {"username": name, "password": password}
        return self.post("/api/v1/auth/login", {**body, "device": device} if device else body, ip=ip)

    def signed_in(self, name="boss", device=DEVICE):
        answer = self.login(name, device=device)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def confirm(self, token):
        answer = self.post("/api/v1/auth/confirm", {"password": PASSWORD}, token=token)
        self.assertEqual(answer.status_code, 200, answer.text)

    def key(self, name="boss", kind="primary", age="2 days", vouched=True):
        """A confirmed key, as if it had been registered a while ago."""
        from tests.authenticator import SoftKey

        key = SoftKey(self.manufacturer, self.MODEL)
        with self.connect() as conn:
            key.id = conn.execute(
                """INSERT INTO security_keys (user_id, kind, aaguid, credential_id, public_key, confirmed_at, vouched)
                                  VALUES (%s,%s,%s,%s,%s,NOW() - %s::interval,%s) RETURNING id""",
                (self.users[name][0], kind, self.MODEL, key.credential_id, key.public_key, age, vouched),
            ).fetchone()[0]
        return key

    def revoke_agent(self, token, server, key=None):
        """With the key, or with the password alone."""
        path = f"/api/v1/infrastructure/servers/{server}/agent/revoke"
        if key is None:
            return self.post(path, token=token, key=uuid.uuid4().hex)
        question = self.post(path + "/begin", token=token)
        if question.status_code != 200:
            return question
        return self.post(path, key.get(question.json()), token=token, key=uuid.uuid4().hex)

    def works(self, token):
        return self.get("/api/v1/server/certificate", token).status_code == 200

    def refresh(self, token):
        return self.post("/api/v1/auth/refresh", {"refresh_token": token})

    def tree(self, organization, grant_to=None, agent_token="agent" * 10):
        """Data center, network, group and server in the organization."""
        with self.connect() as conn:
            center = conn.execute(
                "INSERT INTO data_centers (organization_id, name) VALUES (%s,'D') RETURNING id", (organization,)
            ).fetchone()[0]
            zone = conn.execute(
                """INSERT INTO network_zones (organization_id, data_center_id, name)
                                VALUES (%s,%s,'Z') RETURNING id""",
                (organization, center),
            ).fetchone()[0]
            server, public_id = conn.execute(
                """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name)
                VALUES (%s,%s,%s,'S') RETURNING id, public_id""",
                (organization, center, zone),
            ).fetchone()
            conn.execute(
                """INSERT INTO server_agents (server_id, agent_status, agent_token_hash)
                         VALUES (%s,'active',%s)""",
                (server, hashlib.sha256(agent_token.encode()).hexdigest()),
            )
            if grant_to:
                conn.execute(
                    "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)",
                    (self.users[grant_to][0], server),
                )
        return server, str(public_id)

    def main_organization(self):
        return self.scalar("SELECT id FROM organizations ORDER BY id LIMIT 1")
