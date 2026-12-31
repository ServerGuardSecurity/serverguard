"""The read-only rule of the Viewer role, without a database."""

import contextlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))

try:
    import psycopg
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import auth_api
    import request_guard
    from infrastructure_api import Access
    from viewer_api import responsible_for
except ImportError as error:  # pragma: no cover
    raise unittest.SkipTest(f"API dependencies are not installed: {error}") from error

# Every changing route a Viewer may call. A new one belongs here only if it
# changes nothing but the caller's own sign-in or messages.
OWN_ROUTES = {
    "/api/v1/auth/login",
    "/api/v1/auth/change-password",
    "/api/v1/auth/refresh",
    "/api/v1/auth/logout",
    "/api/v1/auth/confirm",
    "/api/v1/auth/sessions/revoke-all",
    "/api/v1/auth/sessions/{session_id}/revoke",
    "/api/v1/notifications/push",
    "/api/v1/notifications/push/confirm",
    "/api/v1/notifications/preferences",
    "/api/v1/notifications/read-all",
    "/api/v1/notifications/{notification}/read",
    "/api/v1/admin/notifications/read-all",
    "/api/v1/admin/notifications/{notification}/read",
}
# Signing up: the caller has no account to be a Viewer with yet.
SIGN_UP_PREFIXES = ("/api/v1/auth/invitation/",)


class AllowedRoutesTest(unittest.TestCase):
    def test_only_own_routes_are_open(self):
        changing = {
            route.path
            for route in auth_api.app.routes
            if set(getattr(route, "methods", ()) or ()) - set(request_guard.SAFE_METHODS)
        }
        open_routes = {
            path
            for path in changing
            if request_guard.VIEWER_ALLOWED.fullmatch(path.replace("{", "").replace("}", ""))
            and not path.startswith(("/api/v1/agents/", *SIGN_UP_PREFIXES))
        }
        self.assertEqual(open_routes - OWN_ROUTES, set())
        self.assertIn("/api/v1/notifications/{notification}/ack", changing - open_routes)


class ResponsibleTest(unittest.TestCase):
    def test_only_what_the_viewer_sees_is_named(self):
        # Server 1 in data center 10; data center 20 is somebody else's.
        access = Access(1, "v", {"view"}, full=False, acc_server={1}, vis_dc={10})
        rows = [
            (1, "Boss", True, None, None, None, None, None),
            (2, "Mine", False, "operator", "Operator", "data_center", 10, "Own"),
            (2, "Mine", False, "operator", "Operator", "server", 2, "Neighbour"),
            (3, "Other", False, "operator", "Operator", "data_center", 20, "Foreign"),
            (4, "Deleted", False, "operator", "Operator", "server", 1, None),
        ]
        shown = {person["name"]: person for person in responsible_for(rows, access)}
        self.assertEqual(set(shown), {"Boss", "Mine"})
        self.assertEqual(shown["Mine"]["scopes"], [{"type": "data_center", "name": "Own"}])
        self.assertEqual((shown["Boss"]["role_code"], shown["Boss"]["everything"]), ("super_admin", True))


class GuardTest(unittest.TestCase):
    def client(self, read_only):
        # The person, then their valid roles (rbac.load_user, rbac.load_roles).
        permissions = ["infrastructure.view", "security.events.view"] + ([] if read_only else ["agents.enroll"])
        # Since 1.19.0 whoever may change something has a custom role.
        role = ("viewer" if read_only else "night_shift", "", "all", 80, "a", None, None, permissions)

        class Cursor:
            def execute(self, *_):
                if read_only is None:
                    raise psycopg.OperationalError("down")

            def fetchone(self):
                return (1, "v", False)

            def fetchall(self):
                return [role]

        @contextlib.contextmanager
        def cursor():
            yield Cursor()

        @contextlib.contextmanager
        def connection():
            yield type("Connection", (), {"cursor": staticmethod(cursor)})()

        app = FastAPI()
        request_guard.register_request_guard(
            app,
            get_database_connection=connection,
            verify_token=lambda header: {"sub": "1", "confirmed": True} if header else None,
        )
        for path in ("/api/v1/things", "/api/v1/auth/logout"):
            app.api_route(path, methods=["GET", "POST", "PUT", "DELETE"])(lambda: {"success": True})
        return TestClient(app)

    def status(self, read_only, method, path="/api/v1/things"):
        return self.client(read_only).request(method, path, headers={"Authorization": "Bearer t"}).status_code

    def test_viewer_only_looks(self):
        self.assertEqual(self.status(True, "GET"), 200)
        for method in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.status(True, method), 403, method)
        self.assertEqual(self.status(True, "POST", "/api/v1/auth/logout"), 200)

    def test_others_are_not_affected(self):
        self.assertEqual(self.status(False, "POST"), 200)

    def test_unknown_role_changes_nothing(self):
        self.assertEqual(self.status(None, "POST"), 503)


if __name__ == "__main__":
    unittest.main()
