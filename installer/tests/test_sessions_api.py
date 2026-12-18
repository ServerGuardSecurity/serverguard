"""Signing in, sessions and protection of requests, against a real PostgreSQL.

Needs the API packages and a database server where new databases may be made:

    SERVERGUARD_TEST_DSN=postgresql://... python3 -m unittest discover -s tests -t .

Skipped when SERVERGUARD_TEST_DSN is not set.
"""

import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from tests import tls

DSN = os.environ.get("SERVERGUARD_TEST_DSN")
INSTALLER = Path(__file__).resolve().parent.parent
PASSWORD = "correct horse battery"
DEVICE = {"name": "LAPTOP", "operating_system": "Windows 11", "client_version": "1.1.0"}


@unittest.skipUnless(DSN, "SERVERGUARD_TEST_DSN is not set")
class SessionsApiTest(unittest.TestCase):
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

        database = "sg_sessions_" + uuid.uuid4().hex[:8]
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"CREATE DATABASE {database}")

        def drop():
            with psycopg.connect(DSN, autocommit=True) as conn:
                conn.execute(f"DROP DATABASE {database} WITH (FORCE)")

        cls.addClassCleanup(drop)

        certificate, _, cls.pin = tls.create(cls.root / "tls")
        settings = conninfo_to_dict(DSN)
        config = cls.root / "database.env"
        config.write_text("\n".join([
            f"SERVERGUARD_DB_HOST={settings.get('host', '127.0.0.1')}",
            f"SERVERGUARD_DB_PORT={settings.get('port', 5432)}",
            f"SERVERGUARD_DB_NAME={database}",
            f"SERVERGUARD_DB_USER={settings['user']}",
            f"SERVERGUARD_DB_PASSWORD={settings.get('password') or 'unused'}",
            "SERVERGUARD_AUTH_SECRET=" + "s" * 48,
            "SERVERGUARD_PUBLIC_API_URL=https://127.0.0.1:8000",
            f"SERVERGUARD_TLS_CERT_FILE={certificate}"]), encoding="utf-8")
        auth_api.CONFIG_FILE = config
        cls.certificate = certificate
        cls.api = auth_api
        cls.connect = staticmethod(auth_api.get_database_connection)
        with cls.connect() as conn:
            conn.execute((INSTALLER / "modules/postgresql/schema.sql").read_text(encoding="utf-8"))
        cls.hash = auth_api.password_hasher.hash(PASSWORD)
        cls.client = TestClient(auth_api.app, client=("127.0.0.1", 50000))

    def setUp(self):
        with self.connect() as conn:
            conn.execute("""TRUNCATE sessions, session_refresh_tokens, login_attempts, idempotency_keys,
                         security_events, server_agents, server_agent_enrollment_tokens, servers,
                         admin_access_grants, user_roles, admin_invitations, audit_logs CASCADE""")
            conn.execute("DELETE FROM organization_members")
            conn.execute("DELETE FROM organizations WHERE slug='foreign'")
            conn.execute("DELETE FROM users")
            self.users = {}
            for name, is_super in (("boss", True), ("olga", False)):
                self.users[name] = conn.execute(
                    """INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status)
                    VALUES (%s,%s,%s,%s,TRUE,'active') RETURNING id, public_id""",
                    (name, name + "@example.com", self.hash, is_super)).fetchone()
            conn.execute("INSERT INTO user_roles (user_id, role_id) SELECT %s, id FROM roles WHERE code='infrastructure_admin'",
                         (self.users["olga"][0],))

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

    def works(self, token):
        return self.get("/api/v1/server/certificate", token).status_code == 200

    def refresh(self, token):
        return self.post("/api/v1/auth/refresh", {"refresh_token": token})

    def tree(self, organization, grant_to=None, agent_token="agent" * 10):
        """Data center, network, group and server in the organization."""
        with self.connect() as conn:
            center = conn.execute("INSERT INTO data_centers (organization_id, name) VALUES (%s,'D') RETURNING id",
                                  (organization,)).fetchone()[0]
            zone = conn.execute("""INSERT INTO network_zones (organization_id, data_center_id, name)
                                VALUES (%s,%s,'Z') RETURNING id""", (organization, center)).fetchone()[0]
            server, public_id = conn.execute(
                """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name)
                VALUES (%s,%s,%s,'S') RETURNING id, public_id""", (organization, center, zone)).fetchone()
            conn.execute("""INSERT INTO server_agents (server_id, agent_status, agent_token_hash)
                         VALUES (%s,'active',%s)""", (server, hashlib.sha256(agent_token.encode()).hexdigest()))
            if grant_to:
                conn.execute("INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)",
                             (self.users[grant_to][0], server))
        return server, str(public_id)

    def main_organization(self):
        return self.scalar("SELECT id FROM organizations ORDER BY id LIMIT 1")

    # --------------------------------------------------------------- sign in

    def test_wrong_passwords_are_counted_and_lock_the_account(self):
        answers = [self.login(password="wrong") for _ in range(5)]
        unknown = self.login("nobody", "wrong")
        self.assertEqual({a.status_code for a in answers} | {unknown.status_code}, {401})
        self.assertEqual(answers[0].json(), unknown.json())  # nobody learns which names exist
        self.assertEqual(self.scalar("SELECT failed_login_count FROM users WHERE username='boss'"), 5)
        self.assertEqual(self.login().status_code, 401)  # even the right password has to wait
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='account_locked'"), 1)
        self.assertGreaterEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='login_failed'"), 6)
        with self.connect() as conn:
            conn.execute("UPDATE users SET locked_until=NOW() - INTERVAL '1 second'")
        self.assertEqual(self.login().status_code, 200)

    def test_one_address_cannot_try_many_accounts(self):
        for number in range(20):
            self.assertEqual(self.login(f"user{number}", "wrong", ip="198.51.100.1").status_code, 401)
        self.assertEqual(self.login(ip="198.51.100.1").status_code, 429)
        # A forged header does not help, and others are not affected.
        self.assertEqual(self.post("/api/v1/auth/login", {"username": "boss", "password": PASSWORD},
                                   ip="198.51.100.1", **{"X-Forwarded-For": "8.8.8.8"}).status_code, 429)
        self.assertEqual(self.login(ip="198.51.100.2").status_code, 200)

    def test_journal_cannot_be_forged(self):
        unsigned = base64.urlsafe_b64encode(json.dumps({"username": "boss"}).encode()).decode().rstrip("=") + ".x"
        self.post("/api/v1/auth/logout", token=unsigned, **{"X-Forwarded-For": "8.8.8.8"})
        line = json.loads((self.api.audit.session_dir / "access.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual((line["user"], line["ip"]), (None, "203.0.113.7"))

    def test_no_secrets_in_the_journal(self):
        session = self.signed_in()
        self.refresh(session["refresh_token"])
        self.login(password="wrong-secret-password")
        text = "".join(path.read_text(encoding="utf-8") for path in self.api.audit.session_dir.iterdir())
        for secret in (PASSWORD, "wrong-secret-password", session["token"], session["refresh_token"]):
            self.assertNotIn(secret, text)
        stored = self.scalar("SELECT token_hash FROM session_refresh_tokens ORDER BY id LIMIT 1")
        self.assertEqual(stored, hashlib.sha256(session["refresh_token"].encode()).hexdigest())

    # -------------------------------------------------------------- sessions

    def test_session_is_renewed(self):
        session = self.signed_in()
        self.assertEqual(session["expires_in"], 900)
        renewed = self.refresh(session["refresh_token"]).json()
        self.assertTrue(self.works(renewed["token"]))
        self.assertNotEqual(renewed["refresh_token"], session["refresh_token"])
        self.assertTrue(self.refresh(renewed["refresh_token"]).json()["success"])

    def test_reused_refresh_token_ends_the_session(self):
        session = self.signed_in()
        renewed = self.refresh(session["refresh_token"]).json()
        self.assertEqual(self.refresh(session["refresh_token"]).status_code, 401)
        self.assertFalse(self.works(renewed["token"]))
        self.assertEqual(self.refresh(renewed["refresh_token"]).status_code, 401)
        self.assertEqual(self.scalar("SELECT severity FROM security_events WHERE event_type='refresh_token_reused'"),
                         "critical")

    def test_logout_ends_the_session(self):
        session, other = self.signed_in(), self.signed_in()
        self.assertEqual(self.post("/api/v1/auth/logout", token=session["token"]).status_code, 200)
        self.assertFalse(self.works(session["token"]))
        self.assertEqual(self.refresh(session["refresh_token"]).status_code, 401)
        self.assertTrue(self.works(other["token"]))
        # The access token may have expired in the meantime.
        self.assertEqual(self.post("/api/v1/auth/logout", {"refresh_token": other["refresh_token"]}).status_code, 200)
        self.assertFalse(self.works(other["token"]))

    def test_client_without_refresh_tokens_still_works(self):
        session = self.signed_in(device=None)
        self.assertNotIn("refresh_token", session)
        self.assertEqual(session["expires_in"], 3600)
        self.assertTrue(self.works(session["token"]))
        _, server = self.tree(self.main_organization())
        answer = self.client.delete(f"/api/v1/infrastructure/servers/{server}",
                                    headers={"Authorization": "Bearer " + session["token"]})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.post("/api/v1/auth/logout", token=session["token"])
        self.assertFalse(self.works(session["token"]))

    def test_expired_and_forged_tokens(self):
        session = self.signed_in()
        public_id = str(self.scalar("SELECT public_id FROM sessions"))
        user_id = self.users["boss"][0]
        self.assertTrue(self.works(self.api.issue_token(user_id, "boss", public_id, 60)[0]))
        self.assertFalse(self.works(self.api.issue_token(user_id, "boss", public_id, -1)[0]))
        self.assertFalse(self.works(self.api.issue_token(user_id, "boss", str(uuid.uuid4()), 60)[0]))
        # A session belongs to its user.
        self.assertFalse(self.works(self.api.issue_token(self.users["olga"][0], "olga", public_id, 60)[0]))
        payload, signature = session["token"].split(".")
        changed = json.loads(base64.urlsafe_b64decode(payload + "=="))
        changed["sub"] = "1"
        payload = base64.urlsafe_b64encode(json.dumps(changed).encode()).decode().rstrip("=")
        self.assertFalse(self.works(f"{payload}.{signature}"))
        with self.connect() as conn:
            conn.execute("UPDATE sessions SET expires_at=NOW()")
            conn.execute("UPDATE session_refresh_tokens SET expires_at=NOW()")
        self.assertFalse(self.works(session["token"]))
        self.assertEqual(self.refresh(session["refresh_token"]).status_code, 401)

    def test_sessions_survive_a_restart_of_central(self):
        session = self.signed_in()
        self.assertIsNone(getattr(self.api.sessions, "cache", None))
        from fastapi.testclient import TestClient
        self.client = TestClient(self.api.app, client=("127.0.0.1", 50001))  # only the database remembers
        self.assertTrue(self.works(session["token"]))

    def test_password_change_ends_the_other_sessions(self):
        current, stolen = self.signed_in(), self.signed_in()
        answer = self.post("/api/v1/auth/change-password", {
            "current_password": PASSWORD, "new_password": "another long password",
            "confirm_new_password": "another long password"}, token=current["token"])
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertTrue(self.works(current["token"]))
        self.assertFalse(self.works(stolen["token"]))
        self.assertEqual(self.refresh(stolen["refresh_token"]).status_code, 401)

    def test_own_sessions(self):
        first, second = self.signed_in(), self.signed_in()
        stranger = self.signed_in("olga")
        shown = self.get("/api/v1/auth/sessions", first["token"]).json()["sessions"]
        self.assertEqual(len(shown), 2)
        self.assertEqual((shown[0]["device"], shown[0]["ip"]), ("LAPTOP", "203.0.113.7"))
        other = next(item["id"] for item in shown if not item["current"])
        # Somebody else's session looks as if it did not exist.
        self.assertEqual(self.post(f"/api/v1/auth/sessions/{other}/revoke", token=stranger["token"]).status_code, 404)
        self.assertEqual(self.post(f"/api/v1/auth/sessions/{other}/revoke", token=first["token"]).status_code, 200)
        self.assertFalse(self.works(second["token"]))
        third = self.signed_in()
        self.assertEqual(self.post("/api/v1/auth/sessions/revoke-all", token=first["token"]).json()["revoked"], 1)
        self.assertEqual((self.works(first["token"]), self.works(third["token"])), (True, False))
        self.assertTrue(self.works(stranger["token"]))

    def test_super_administrator_ends_sessions_of_others(self):
        boss, olga = self.signed_in(), self.signed_in("olga")
        path = f"/api/v1/admin/administrators/{self.users['olga'][1]}/sessions"
        self.assertEqual(len(self.get(path, boss["token"]).json()["sessions"]), 1)
        self.assertEqual(self.get(path, olga["token"]).status_code, 403)
        self.post("/api/v1/auth/confirm", {"password": PASSWORD}, token=boss["token"])
        answer = self.post(path + "/revoke-all", token=boss["token"], key=uuid.uuid4().hex)
        self.assertEqual(answer.json(), {"success": True, "revoked": 1})
        self.assertFalse(self.works(olga["token"]))

    def test_disabled_user_is_out_at_once(self):
        olga = self.signed_in("olga")
        with self.connect() as conn:
            conn.execute("UPDATE users SET is_active=FALSE WHERE username='olga'")
        self.assertFalse(self.works(olga["token"]))
        self.assertEqual(self.refresh(olga["refresh_token"]).status_code, 401)

    # -------------------------------------------------------------- requests

    def test_request_is_carried_out_once(self):
        boss = self.signed_in()
        key = uuid.uuid4().hex
        body = {"name": "Center"}
        first = self.post("/api/v1/infrastructure/data-centers", body, token=boss["token"], key=key)
        again = self.post("/api/v1/infrastructure/data-centers", body, token=boss["token"], key=key)
        self.assertEqual((first.status_code, again.status_code), (200, 409))
        self.assertEqual(again.json()["code"], "duplicate_request")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM data_centers WHERE name='Center'"), 1)
        with self.connect() as conn:
            conn.execute("DELETE FROM data_centers WHERE name='Center'")

    def test_failed_request_may_be_tried_again(self):
        boss = self.signed_in()
        key = uuid.uuid4().hex
        wrong = {"name": "N", "data_center_id": 999999}
        for _ in range(2):
            self.assertEqual(self.post("/api/v1/infrastructure/networks", wrong, token=boss["token"],
                                       key=key).status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM idempotency_keys"), 0)

    def test_critical_action_needs_the_password(self):
        boss = self.signed_in()
        _, server = self.tree(self.main_organization())
        with self.connect() as conn:
            conn.execute("UPDATE sessions SET authenticated_at=NOW() - INTERVAL '1 hour'")

        def delete(key=None):
            headers = {"Authorization": "Bearer " + boss["token"], **({"Idempotency-Key": key} if key else {})}
            return self.client.delete(f"/api/v1/infrastructure/servers/{server}", headers=headers)

        self.assertEqual(delete().json()["code"], "idempotency_key_required")
        refused = delete(uuid.uuid4().hex)
        self.assertEqual((refused.status_code, refused.json()["code"]), (403, "confirmation_required"))
        wrong = self.post("/api/v1/auth/confirm", {"password": "wrong"}, token=boss["token"])
        self.assertEqual((wrong.status_code, wrong.json()["code"]), (403, "wrong_password"))
        self.assertEqual(delete(uuid.uuid4().hex).status_code, 403)
        self.assertEqual(self.post("/api/v1/auth/confirm", {"password": PASSWORD}, token=boss["token"]).status_code, 200)
        self.assertEqual(delete(uuid.uuid4().hex).status_code, 200)

    def test_confirmation_cannot_be_used_to_guess_the_password(self):
        boss = self.signed_in()
        codes = [self.post("/api/v1/auth/confirm", {"password": "wrong"}, token=boss["token"]).status_code
                 for _ in range(6)]
        self.assertEqual(codes, [403] * 5 + [429])

    def test_foreign_server_and_organization(self):
        with self.connect() as conn:
            foreign = conn.execute("INSERT INTO organizations (name, slug) VALUES ('F','foreign') RETURNING id").fetchone()[0]
        _, own = self.tree(self.main_organization(), grant_to="olga")
        _, other = self.tree(self.main_organization(), agent_token="other" * 10)
        olga, boss = self.signed_in("olga"), self.signed_in()
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{own}/agent", olga["token"]).status_code, 200)
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{other}/agent", olga["token"]).status_code, 403)
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{other}/telemetry", olga["token"]).status_code, 403)

        body = {"name": "Center", "organization_id": foreign}
        with self.connect() as conn:
            conn.execute("INSERT INTO admin_access_grants (user_id, scope_type) VALUES (%s,'global')",
                         (self.users["olga"][0],))
        self.assertEqual(self.post("/api/v1/infrastructure/data-centers", body, token=olga["token"]).status_code, 403)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM data_centers WHERE organization_id=%s", foreign), 0)
        own_body = {"name": "Center", "organization_id": self.main_organization()}
        self.assertEqual(self.post("/api/v1/infrastructure/data-centers", own_body, token=olga["token"]).status_code, 200)
        self.assertEqual(self.post("/api/v1/infrastructure/data-centers", body, token=boss["token"]).status_code, 200)
        with self.connect() as conn:
            conn.execute("DELETE FROM data_centers WHERE name='Center'")

    def test_wrong_identifiers_and_closed_documentation(self):
        boss = self.signed_in()
        for path in ("servers/1/telemetry", "server-groups/x/servers", "networks/'/server-groups"):
            self.assertEqual(self.get(f"/api/v1/infrastructure/{path}", boss["token"]).status_code, 422, path)
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.client.get(path).status_code, 404)

    # ----------------------------------------------------------------- agent

    def agent(self, path, token, body=None):
        return self.post("/api/v1/agents/" + path, body or {}, token=token)

    def test_agent_token_is_renewed_without_a_gap(self):
        self.tree(self.main_organization())
        old = "agent" * 10
        lost = self.agent("rotate-token", old).json()["agent_token"]  # the answer never arrived
        self.assertEqual(self.agent("heartbeat", old).status_code, 200)
        new = self.agent("rotate-token", old).json()["agent_token"]
        self.assertEqual(self.agent("heartbeat", lost).status_code, 401)
        self.assertEqual(self.agent("heartbeat", new).status_code, 200)
        self.assertEqual(self.agent("heartbeat", old).status_code, 401)
        self.assertEqual(self.agent("heartbeat", new).json()["certificate"], {"current": self.pin, "next": None})

    def test_agent_is_revoked(self):
        _, server = self.tree(self.main_organization())
        boss, old = self.signed_in(), "agent" * 10
        pending = self.agent("rotate-token", old).json()["agent_token"]
        path = f"/api/v1/infrastructure/servers/{server}"
        self.assertEqual(self.post(path + "/agent/revoke", token=boss["token"], key=uuid.uuid4().hex).status_code, 200)
        self.assertEqual([self.agent("heartbeat", token).status_code for token in (old, pending)], [401, 401])
        enrollment = self.post(path + "/enrollment", token=boss["token"]).json()["enrollment_token"]
        fresh = self.post("/api/v1/agents/enroll", {"token": enrollment}).json()["agent_token"]
        self.assertEqual(self.agent("heartbeat", fresh).status_code, 200)
        self.assertEqual(self.post("/api/v1/agents/enroll", {"token": enrollment}).status_code, 401)

    # ----------------------------------------------------------- certificate

    def test_planned_certificate_replacement(self):
        import certificate

        key = self.certificate.with_suffix(".key")
        boss = self.signed_in()
        certificate.prepare(self.certificate, key, 30)
        self.addCleanup(lambda: [Path(f"{path}.next").unlink(missing_ok=True) for path in (self.certificate, key)])
        pins = self.get("/api/v1/server/certificate", boss["token"]).json()["certificate"]
        self.assertEqual(pins["current"], self.pin)
        self.assertNotIn(pins["next"], (None, self.pin))
        self.assertEqual(Path(f"{key}.next").stat().st_mode & 0o777, 0o600)

        def broken():
            raise RuntimeError("nginx")

        with self.assertRaises(RuntimeError):
            certificate.activate(self.certificate, key, reload=broken)
        self.assertEqual(certificate.fingerprint_of(self.certificate), self.pin)
        certificate.activate(self.certificate, key, reload=lambda: None)
        self.assertEqual(self.get("/api/v1/server/certificate", boss["token"]).json()["certificate"],
                         {"current": pins["next"], "next": None})
        type(self).pin = pins["next"]


if __name__ == "__main__":
    unittest.main()
