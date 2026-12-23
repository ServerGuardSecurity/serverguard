"""Signing in, sessions and protection of requests, against a real PostgreSQL.

Needs the API packages and a database server where new databases may be made:

    SERVERGUARD_TEST_DSN=postgresql://... python3 -m unittest discover -s tests -t .

Skipped when SERVERGUARD_TEST_DSN is not set.
"""

import base64
import hashlib
import json
import unittest
import uuid
from pathlib import Path

from tests.central import PASSWORD, CentralTest


class SessionsApiTest(CentralTest):
    # --------------------------------------------------------------- sign in

    def test_wrong_passwords_make_only_that_address_wait(self):
        answers = [self.login("Boss", password="wrong") for _ in range(5)]  # case does not help
        unknown = self.login("nobody", "wrong")
        self.assertEqual({a.status_code for a in answers} | {unknown.status_code}, {401})
        self.assertEqual(answers[0].json(), unknown.json())  # nobody learns which names exist
        self.assertGreaterEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='login_failed'"), 6)
        self.assertEqual(self.login().status_code, 429)  # even the right password has to wait here
        # A known name does not let anybody lock its owner out.
        self.assertEqual(self.login(ip="198.51.100.9").status_code, 200)
        self.assertIsNone(self.scalar("SELECT locked_until FROM users WHERE username='boss'"))
        # An unknown name is refused the same way: nothing to learn from it.
        for _ in range(4):
            self.login("nobody", "wrong")
        self.assertEqual(self.login("nobody", "wrong").status_code, 429)
        with self.connect() as conn:
            conn.execute("UPDATE login_attempts SET attempted_at = attempted_at - INTERVAL '16 minutes'")
        self.assertEqual(self.login().status_code, 200)

    def test_success_starts_counting_again(self):
        for _ in range(4):
            self.login(password="wrong")
        self.assertEqual(self.login().status_code, 200)
        self.assertEqual(self.login(password="wrong").status_code, 401)
        self.assertEqual(self.login().status_code, 200)

    def test_brute_force_from_many_addresses_stops_the_account(self):
        limit = self.api.MAX_FAILED_ATTEMPTS_PER_ACCOUNT
        for number in range(limit):
            ip = f"198.51.{100 + number // self.api.MAX_FAILED_ATTEMPTS}.{number % self.api.MAX_FAILED_ATTEMPTS + 1}"
            self.assertEqual(self.login(password="wrong", ip=ip).status_code, 401)
        self.assertEqual(self.login(ip="192.0.2.1").status_code, 429)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='account_locked'"), 1)
        self.assertEqual(self.login("olga", ip="192.0.2.1").status_code, 200)  # other accounts are not affected

    # ----------------------------------------------------------- invitations

    def invited(self, expires="15 minutes", used=False, revoked=False):
        """olga has been invited and has not chosen her own password yet."""
        with self.connect() as conn:
            conn.execute("UPDATE users SET must_change_password=TRUE WHERE username='olga'")
            conn.execute(
                """INSERT INTO admin_invitations (user_id, created_by, token_hash, expires_at, used_at, revoked_at)
                VALUES (%s,%s,%s,NOW() + %s::interval,%s,%s)""",
                (
                    self.users["olga"][0],
                    self.users["boss"][0],
                    uuid.uuid4().hex,
                    expires,
                    "now" if used else None,
                    "now" if revoked else None,
                ),
            )

    def change_password(self, token):
        return self.post(
            "/api/v1/auth/change-password",
            {
                "current_password": PASSWORD,
                "new_password": "another long password",
                "confirm_new_password": "another long password",
            },
            token=token,
        )

    def test_invited_administrator_registers(self):
        self.invited()
        session = self.signed_in("olga")
        self.assertEqual(self.change_password(session["token"]).status_code, 200)
        self.assertIsNotNone(self.scalar("SELECT used_at FROM admin_invitations"))

    def test_temporary_password_ends_with_the_invitation(self):
        for state in ({"expires": "-1 minute"}, {"used": True}, {"revoked": True}):
            with self.subTest(**state):
                with self.connect() as conn:
                    conn.execute("DELETE FROM admin_invitations")
                self.invited(**state)
                answer = self.login("olga")
                self.assertEqual((answer.status_code, answer.json()["code"]), (403, "invitation_expired"))
                self.assertNotIn("token", answer.json())

    def test_registration_cannot_be_finished_after_the_invitation_ended(self):
        self.invited()
        session = self.signed_in("olga")
        with self.connect() as conn:  # the Super Administrator made a new link
            conn.execute("UPDATE admin_invitations SET revoked_at=NOW()")
        answer = self.change_password(session["token"])
        self.assertEqual((answer.status_code, answer.json()["code"]), (403, "invitation_expired"))
        self.assertTrue(self.scalar("SELECT must_change_password FROM users WHERE username='olga'"))
        self.assertEqual(self.scalar("SELECT status FROM sessions WHERE user_id=%s", self.users["olga"][0]), "revoked")

    def test_slow_typing_at_the_last_minute_still_counts(self):
        self.invited()
        session = self.signed_in("olga")
        with self.connect() as conn:  # expired after she had signed in
            conn.execute("UPDATE admin_invitations SET expires_at=NOW() - INTERVAL '1 second'")
            conn.execute("UPDATE sessions SET authenticated_at=NOW() - INTERVAL '1 minute'")
        self.assertEqual(self.change_password(session["token"]).status_code, 200)

    def test_one_address_cannot_try_many_accounts(self):
        for number in range(20):
            self.assertEqual(self.login(f"user{number}", "wrong", ip="198.51.100.1").status_code, 401)
        self.assertEqual(self.login(ip="198.51.100.1").status_code, 429)
        # A forged header does not help, and others are not affected.
        self.assertEqual(
            self.post(
                "/api/v1/auth/login",
                {"username": "boss", "password": PASSWORD},
                ip="198.51.100.1",
                **{"X-Forwarded-For": "8.8.8.8"},
            ).status_code,
            429,
        )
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
        self.assertEqual(
            self.scalar("SELECT severity FROM security_events WHERE event_type='refresh_token_reused'"), "critical"
        )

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
        # It is not an exception for critical actions: anybody can pretend to be old.
        _, server = self.tree(self.main_organization())
        revoke = f"/api/v1/infrastructure/servers/{server}/agent/revoke"
        self.assertEqual(self.post(revoke, token=session["token"]).status_code, 400)
        refused = self.post(revoke, token=session["token"], key=uuid.uuid4().hex)
        self.assertEqual((refused.status_code, refused.json()["code"]), (403, "confirmation_required"))
        self.assertEqual(self.agent("heartbeat", "agent" * 10).status_code, 200)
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
        answer = self.post(
            "/api/v1/auth/change-password",
            {
                "current_password": PASSWORD,
                "new_password": "another long password",
                "confirm_new_password": "another long password",
            },
            token=current["token"],
        )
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
            self.assertEqual(
                self.post("/api/v1/infrastructure/networks", wrong, token=boss["token"], key=key).status_code, 400
            )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM idempotency_keys"), 0)

    def test_critical_action_needs_the_password(self):
        boss = self.signed_in()
        _, server = self.tree(self.main_organization())

        def revoke(key=None):
            return self.post(f"/api/v1/infrastructure/servers/{server}/agent/revoke", token=boss["token"], key=key)

        self.assertEqual(revoke().json()["code"], "idempotency_key_required")
        refused = revoke(uuid.uuid4().hex)  # signing in a moment ago is not enough
        self.assertEqual((refused.status_code, refused.json()["code"]), (403, "confirmation_required"))
        wrong = self.post("/api/v1/auth/confirm", {"password": "wrong"}, token=boss["token"])
        self.assertEqual((wrong.status_code, wrong.json()["code"]), (403, "wrong_password"))
        self.assertEqual(revoke(uuid.uuid4().hex).status_code, 403)
        self.confirm(boss["token"])
        self.assertEqual(self.agent("heartbeat", "agent" * 10).status_code, 200)
        with self.connect() as conn:
            conn.execute("UPDATE sessions SET confirmed_at=NOW() - INTERVAL '11 minutes'")
        self.assertEqual(revoke(uuid.uuid4().hex).status_code, 403)
        self.confirm(boss["token"])
        self.assertEqual(revoke(uuid.uuid4().hex).status_code, 200)
        # The password was used up: the next action needs it again.
        self.assertEqual(revoke(uuid.uuid4().hex).json()["code"], "confirmation_required")

    def test_confirmation_cannot_be_used_to_guess_the_password(self):
        boss = self.signed_in()
        codes = [
            self.post("/api/v1/auth/confirm", {"password": "wrong"}, token=boss["token"]).status_code for _ in range(6)
        ]
        self.assertEqual(codes, [403] * 5 + [429])

    def test_foreign_server_and_organization(self):
        with self.connect() as conn:
            foreign = conn.execute(
                "INSERT INTO organizations (name, slug) VALUES ('F','foreign') RETURNING id"
            ).fetchone()[0]
        _, own = self.tree(self.main_organization(), grant_to="olga")
        _, other = self.tree(self.main_organization(), agent_token="other" * 10)
        olga, boss = self.signed_in("olga"), self.signed_in()
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{own}/agent", olga["token"]).status_code, 200)
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{other}/agent", olga["token"]).status_code, 403)
        self.assertEqual(self.get(f"/api/v1/infrastructure/servers/{other}/telemetry", olga["token"]).status_code, 403)

        body = {"name": "Center", "organization_id": foreign}
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO admin_access_grants (user_id, scope_type) VALUES (%s,'global')", (self.users["olga"][0],)
            )
        self.assertEqual(self.post("/api/v1/infrastructure/data-centers", body, token=olga["token"]).status_code, 403)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM data_centers WHERE organization_id=%s", foreign), 0)
        own_body = {"name": "Center", "organization_id": self.main_organization()}
        self.assertEqual(
            self.post("/api/v1/infrastructure/data-centers", own_body, token=olga["token"]).status_code, 200
        )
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
        self.assertEqual(self.revoke_agent(boss["token"], server).json()["code"], "confirmation_required")
        self.confirm(boss["token"])
        self.assertEqual(self.revoke_agent(boss["token"], server).status_code, 200)
        self.assertEqual(
            self.scalar("SELECT details->>'method' FROM audit_logs WHERE action='agent.revoke'"), "password"
        )
        self.assertEqual([self.agent("heartbeat", token).status_code for token in (old, pending)], [401, 401])
        self.confirm(boss["token"])
        enrollment = self.post(path + "/enrollment", token=boss["token"], key=uuid.uuid4().hex).json()[
            "enrollment_token"
        ]
        fresh = self.post("/api/v1/agents/enroll", {"token": enrollment}).json()["agent_token"]
        self.assertEqual(self.agent("heartbeat", fresh).status_code, 200)
        self.assertEqual(self.post("/api/v1/agents/enroll", {"token": enrollment}).status_code, 401)

    def test_only_super_administrators_revoke_agents(self):
        _, server = self.tree(self.main_organization(), grant_to="olga")
        olga = self.signed_in("olga")["token"]
        path = f"/api/v1/infrastructure/servers/{server}/agent"
        shown = self.get(path, olga).json()["agent"]
        self.assertEqual((shown["can_manage"], shown["can_revoke"]), (True, False))
        self.assertTrue(self.get(path, self.signed_in()["token"]).json()["agent"]["can_revoke"])
        for role in ("infrastructure_admin", "viewer"):
            with self.subTest(role):
                with self.connect() as conn:
                    conn.execute("UPDATE user_roles SET role_id=(SELECT id FROM roles WHERE code=%s)", (role,))
                self.confirm(olga)
                refused = self.revoke_agent(olga, server)
                self.assertEqual((refused.status_code, refused.json()["code"]), (403, "not_permitted"))
        self.assertEqual(self.agent("heartbeat", "agent" * 10).status_code, 200)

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
        self.assertEqual(
            self.get("/api/v1/server/certificate", boss["token"]).json()["certificate"],
            {"current": pins["next"], "next": None},
        )
        type(self).pin = pins["next"]


if __name__ == "__main__":
    unittest.main()
