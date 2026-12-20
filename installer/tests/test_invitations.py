"""Registration state of administrators; no database needed, only the API packages.

    cd installer && python3 -m unittest discover -s tests -t .

The SQL is checked on Central itself by ``migrate.py --check``.
"""

import contextlib
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))
try:
    import admin_management_api as api
    from fastapi import FastAPI
except ImportError:  # fastapi or psycopg is not installed
    api = None

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
PUBLIC_ID = "11111111-1111-1111-1111-111111111111"


class FakeCursor:
    """Answers the queries of one administrator and remembers all statements."""

    def __init__(self, user, log):
        self.user, self.log, self.row = user, log, None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, parameters=None):
        sql = " ".join(sql.split())
        self.log.append((sql, parameters))
        if "FOR UPDATE" in sql:
            self.row = (5, False, "olga", "operator") if self.user else None
        elif sql.startswith("SELECT u.id, u.username"):
            self.row = (5, "olga", "Olga", "K", "o@example.com", self.user["new"], self.user["active"], "Operator")

    def fetchone(self):
        return self.row

    def fetchall(self):
        return []


@unittest.skipUnless(api, "fastapi and psycopg are not installed")
class RegistrationTest(unittest.TestCase):
    def state(self, must_change, invited=NOW, expired=False, used=None):
        return api.describe_registration(must_change, NOW, invited, NOW + timedelta(minutes=15), expired, used)

    def test_states(self):
        self.assertEqual(self.state(True)["state"], "waiting")
        self.assertEqual(self.state(True, expired=True)["state"], "expired")
        self.assertEqual(self.state(True, expired=None)["state"], "waiting")  # no expiration
        self.assertEqual(self.state(True, invited=None)["state"], "no_link")
        # An old link does not matter once the own password was chosen.
        self.assertEqual(self.state(False, expired=True)["state"], "registered")
        self.assertEqual(self.state(False, used=NOW)["registered_at"], NOW.timestamp())

    def recreate(self, user, minutes=15, denied=None):
        app, log = FastAPI(), []
        connection = SimpleNamespace(cursor=lambda: FakeCursor(user, log))
        api.register_admin_management_routes(
            app,
            get_database_connection=lambda: contextlib.nullcontext(connection),
            require_super_admin=lambda header: (None, denied) if denied else ({"id": 1, "username": "root"}, None),
            resolve_access_grants=None,
            hash_password=lambda password: "hash:" + password,
            invitation_expiry_options={15, 60},
            create_invitation_link=lambda token: "link:" + token,
        )
        route = next(r for r in app.routes if getattr(r, "path", "").endswith("/invitation"))
        answer = route.endpoint(PUBLIC_ID, api.InvitationRecreateRequest(expires_in_minutes=minutes), "Bearer x")
        return answer, [sql for sql, _ in log], log

    def test_new_link_replaces_the_old_one(self):
        answer, statements, log = self.recreate({"new": True, "active": True})
        self.assertTrue(answer["success"])
        self.assertTrue(any("SET revoked_at = NOW()" in sql for sql in statements))
        self.assertTrue(any("INSERT INTO admin_invitations" in sql for sql in statements))
        # Whoever signed in with the old temporary password is signed out.
        self.assertTrue(any(sql.startswith("UPDATE sessions SET status='revoked'") for sql in statements))
        # Only hashes of the token and the password are stored.
        token = answer["invitation"]["link"].removeprefix("link:")
        stored = [value for _, values in log for value in (values or ()) if isinstance(value, str)]
        self.assertNotIn(token, stored)
        self.assertNotIn(answer["temporary_password"], stored)

    def test_refusals_change_nothing(self):
        for user, minutes, status in (
            ({"new": False, "active": True}, 15, 409),  # already registered
            ({"new": True, "active": False}, 15, 409),  # disabled
            (None, 15, 404),
            ({"new": True, "active": True}, 7, 422),
        ):
            answer, statements, _ = self.recreate(user, minutes)
            self.assertEqual(answer.status_code, status)
            self.assertFalse([sql for sql in statements if not sql.startswith("SELECT")])

    def test_only_a_super_administrator(self):
        refusal = object()
        answer, statements, _ = self.recreate({"new": True, "active": True}, denied=refusal)
        self.assertIs(answer, refusal)
        self.assertEqual(statements, [])


if __name__ == "__main__":
    unittest.main()
