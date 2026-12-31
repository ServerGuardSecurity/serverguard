"""The Viewer role against the real API and database (see tests/central.py)."""

import unittest
import uuid

from tests.central import CentralTest, switch_role

SERVERS = "/api/v1/infrastructure/servers"
VIEWER_SERVERS = "/api/v1/viewer/servers"


class ViewerRoleTest(CentralTest):
    def viewer(self):
        """Olga as a Viewer of one server. Returns (token, public id of the server)."""
        _, server = self.tree(self.main_organization(), grant_to="olga")
        self.role("viewer")
        return self.signed_in("olga")["token"], server

    def role(self, code, expires=None):
        with self.connect() as conn:
            switch_role(conn, self.users["olga"][0], code, expires)

    def test_looks_but_changes_nothing(self):
        token, server = self.viewer()
        for path in (SERVERS, VIEWER_SERVERS, "/api/v1/infrastructure/map", f"{SERVERS}/{server}/agent"):
            self.assertEqual(self.get(path, token).status_code, 200, path)
        for path in (
            SERVERS,
            f"{SERVERS}/{server}/enrollment",
            f"{SERVERS}/{server}/agent",
            "/api/v1/security-keys/register/begin",
            f"/api/v1/notifications/{uuid.uuid4()}/ack",
        ):
            answer = self.post(path, token=token)
            self.assertEqual((answer.status_code, answer.json()["code"]), (403, "not_permitted"), path)
        self.assertEqual(self.post("/api/v1/notifications/read-all", token=token).status_code, 200)

    def test_does_not_see_how_to_sign_in_to_servers(self):
        token, _ = self.viewer()
        with self.connect() as conn:
            conn.execute("UPDATE servers SET management_username='root', management_url='ssh://s', management_port=22")
        shown = self.get(SERVERS, token).json()["servers"][0]
        self.assertEqual(
            [shown[field] for field in ("management_username", "management_url", "management_port")],
            [None, None, None],
        )
        self.role("operator")
        self.assertEqual(self.get(SERVERS, token).json()["servers"][0]["management_username"], "root")

    def test_sees_who_is_responsible_and_nothing_more(self):
        token, _ = self.viewer()
        answer = self.get("/api/v1/viewer/administrators", token)
        self.assertEqual(answer.status_code, 200, answer.text)
        people = {person["name"]: person for person in answer.json()["administrators"]}
        self.assertEqual(set(people), {"boss", "olga"})
        self.assertTrue(people["boss"]["everything"])
        self.assertEqual(people["olga"]["scopes"], [{"type": "server", "name": "S"}])
        for person in people.values():
            self.assertEqual(set(person), {"name", "role_code", "role_name", "everything", "scopes"})
        self.assertNotIn("@example.com", answer.text)
        # 1.19.0: the viewer API answers whoever may look, each object checked as everywhere.
        self.role("operator")
        self.assertEqual(self.get("/api/v1/viewer/administrators", token).status_code, 200)
        with self.connect() as conn:
            conn.execute("UPDATE user_roles SET revoked_at=NOW(), revoke_reason='test' WHERE revoked_at IS NULL "
                         "AND user_id=%s", (self.users["olga"][0],))
        self.assertEqual(self.get("/api/v1/viewer/administrators", token).status_code, 403)

    def test_expired_role_shows_nothing_and_changes_nothing(self):
        token, server = self.viewer()
        self.role("viewer", expires="-1 minute")
        for path in (SERVERS, VIEWER_SERVERS):
            self.assertEqual(self.get(path, token).status_code, 403, path)
        self.assertEqual(self.post(f"{SERVERS}/{server}/agent", token=token).status_code, 403)


if __name__ == "__main__":
    unittest.main()
