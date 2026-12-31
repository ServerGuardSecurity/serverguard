#!/usr/bin/env python3
"""Update the Central database. Run as root on Central, with the API's Python:

    cd /opt/serverguard/installer/fastapi
    .venv/bin/python migrate.py --check    # try everything, keep nothing
    .venv/bin/python migrate.py            # backup, then update
    .venv/bin/python migrate.py --rollback # backup, then 1.7.0 or newer -> 1.6.0

Connects as the PostgreSQL superuser "postgres" through the local socket, which
only root can do: the API's own role does not own the tables. The tests of
--check run with the rights of the API.

--check runs the migration and the new queries on the real database inside one
transaction and then rolls it back. Other requests wait for that moment, as
they do during the update itself.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

CONFIG_FILE = Path("/etc/serverguard/database.env")
BACKUP_DIRECTORY = Path("/var/backups/serverguard")
APP_ROLE = "serverguard_app"
MIGRATIONS = [
    ("1.5.0", "migration_1.5.0_notifications.sql"),
    ("1.6.0", "migration_1.6.0_security.sql"),
    ("1.7.0", "migration_1.7.0_protected_operations.sql"),
    ("1.8.0", "migration_1.8.0_company_mail.sql"),
    ("1.9.0", "migration_1.9.0_event_retention.sql"),
    ("1.10.0", "migration_1.10.0_roles.sql"),
    ("1.11.0", "migration_1.11.0_agent_relay.sql"),
    ("1.12.0", "migration_1.12.0_relay_v1_removed.sql"),
    ("1.13.0", "migration_1.13.0_access_control.sql"),
    ("1.14.0", "migration_1.14.0_ssh_sessions.sql"),
    ("1.15.0", "migration_1.15.0_ssh_bastions.sql"),
    ("1.16.0", "migration_1.16.0_server_operations.sql"),
    ("1.17.0", "migration_1.17.0_databases.sql"),
    ("1.18.0", "migration_1.18.0_access_requests.sql"),
    ("1.19.0", "migration_1.19.0_two_roles.sql"),
]
ROLLBACK = ("1.7.0", "rollback_1.7.0.sql")


class CheckFinished(Exception):
    """Leaves the transaction, so that PostgreSQL forgets all changes."""


def load_config() -> dict[str, str]:
    config = {}
    for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.strip().partition("=")
        if separator and not key.startswith("#"):
            config[key.strip()] = value.strip()
    return config


def connect(config: dict[str, str]):
    """As superuser: the server checks the system user at the other end of the socket."""
    if config["SERVERGUARD_DB_USER"] != APP_ROLE:
        raise RuntimeError(f"The API has to use the role {APP_ROLE}, not {config['SERVERGUARD_DB_USER']}.")
    os.seteuid(pwd.getpwnam("postgres").pw_uid)
    try:
        return psycopg.connect(
            host="/var/run/postgresql",
            port=int(config["SERVERGUARD_DB_PORT"]),
            dbname=config["SERVERGUARD_DB_NAME"],
            user="postgres",
            connect_timeout=5,
        )
    finally:
        os.seteuid(0)


def backup(config: dict[str, str]) -> Path:
    BACKUP_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = BACKUP_DIRECTORY / f"{config['SERVERGUARD_DB_NAME']}_{datetime.now():%Y-%m-%d_%H-%M-%S}.dump"
    with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        subprocess.run(
            [
                "runuser",
                "-u",
                "postgres",
                "--",
                "pg_dump",
                "--format=custom",
                "--port",
                config["SERVERGUARD_DB_PORT"],
                config["SERVERGUARD_DB_NAME"],
            ],
            check=True,
            stdout=output,
        )
    return target


def version_number(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def pending(cur) -> list[tuple[str, str]]:
    """Migrations newer than the database. A fresh installation knows only its
    own version, not the earlier ones it already contains."""
    cur.execute("SELECT version FROM schema_versions")
    newest = max(version_number(row[0]) for row in cur.fetchall())
    return [item for item in MIGRATIONS if version_number(item[0]) > newest]


def apply(cur, up_to: str | None = None) -> list[str]:
    cur.execute("SET LOCAL lock_timeout = '15s'")  # do not hold up the API forever
    migrations = pending(cur)
    if up_to is not None:
        migrations = migrations[: [version for version, _ in migrations].index(up_to) + 1]
    for _, name in migrations:
        cur.execute((Path(__file__).resolve().parent / name).read_text(encoding="utf-8"))
    return [version for version, _ in migrations]


def export_operations(cur, target: Path) -> None:
    """The rollback removes these tables, so their contents are kept in a file."""
    tables = (
        "protected_operations",
        "operation_approvals",
        "operation_history",
        "security_keys",
        "security_key_models",
        "security_assertions",
        "protected_settings",
    )
    cur = cur.connection.cursor(row_factory=dict_row)
    contents = {table: cur.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall() for table in tables}
    with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as output:
        json.dump(
            contents,
            output,
            ensure_ascii=False,
            indent=1,
            default=lambda value: value.hex() if isinstance(value, bytes) else str(value),
        )


def roll_back(cur, export_to: Path) -> None:
    cur.execute("SET LOCAL lock_timeout = '15s'")
    cur.execute("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1")
    newest = cur.fetchone()[0]
    # Incidents, maintenance work and the history of roles of 1.10.0 are records
    # that must stay; a rollback would also make revoked roles valid again.
    # The certificates of the relay of 1.11.0 are history in the same way.
    if version_number(newest) >= version_number("1.10.0"):
        raise RuntimeError(f"{newest} is not rolled back: restore the backup made before the update instead.")
    # The same script also removes what 1.8.0 and 1.9.0 added.
    if newest not in (ROLLBACK[0], "1.8.0", "1.9.0"):
        raise RuntimeError(f"The database does not have version {ROLLBACK[0]} or newer.")
    export_operations(cur, export_to)
    cur.execute((Path(__file__).resolve().parent / ROLLBACK[1]).read_text(encoding="utf-8"))


class SharedConnection:
    """Lets modules that open their own connection work in our transaction."""

    def __init__(self, connection) -> None:
        self.connection = connection

    def __call__(self):
        return contextlib.nullcontext(self.connection)


def self_check(connection) -> None:
    """Run the new code once against the real tables and settings."""
    import admin_management_api
    import connection_map
    import notifications
    import protected_operations
    import request_guard
    import sessions
    from fastapi import FastAPI

    connect_here = SharedConnection(connection)
    with connection.cursor() as cur:
        cur.execute("""SELECT id FROM users WHERE is_super_admin AND is_active AND status='active'
                       AND deleted_at IS NULL ORDER BY id LIMIT 1""")
        row = cur.fetchone()
        if row is None:
            raise RuntimeError("There is no active Super Administrator.")
        user = str(row[0])
        cur.execute(f"SET LOCAL ROLE {APP_ROLE}")  # from here on with the rights of the API

    connection_map.ConnectionMap(connect_here).sweep()
    print("  connection map: ok")

    with connection.cursor() as cur:
        if int(user) not in admin_management_api.load_registrations(cur):
            raise RuntimeError("The registration of the Super Administrator was not found.")
        for number, minutes in enumerate((15, None)):
            admin_management_api.replace_invitation(cur, int(user), int(user), f"check-{number}", "check", minutes)
        if admin_management_api.load_registrations(cur, int(user))[int(user)]["invited_at"] is None:
            raise RuntimeError("The new invitation was not found.")
    print("  invitations: ok")

    with connection.cursor() as cur:
        session = sessions.create_session(cur, int(user), sessions.Device(name="check"), "127.0.0.1", "migrate.py")
        renewed = sessions.renew(cur, session["refresh_token"], None)
        if renewed is None or sessions.renew(cur, session["refresh_token"], None) is not None:
            raise RuntimeError("Sessions are not renewed correctly.")
        if any(item["id"] == session["public_id"] for item in sessions.list_sessions(cur, int(user), None)):
            raise RuntimeError("A reused refresh token did not end the session.")
        sessions.clean_up(cur)
        cur.execute("INSERT INTO idempotency_keys (user_id, key) VALUES (%s, 'migrate.py --check')", (int(user),))
        request_guard.clean_up(cur)
    print("  sessions: ok")

    protected_operations.OperationWorker(connect_here).run_once()
    for table in (
        "data_centers",
        "network_zones",
        "server_groups",
        "servers",
        "audit_logs",
        "operation_history",
        "security_keys",
        "security_assertions",
    ):
        try:
            with connection.transaction(), connection.cursor() as cur:
                cur.execute(f"DELETE FROM {table}")
        except psycopg.errors.InsufficientPrivilege:
            continue
        raise RuntimeError(f"The API can still delete from {table}.")
    print("  protected operations: ok")

    with connection.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM organization_mail_settings")
    print("  company mail: ok")

    import rbac

    with connection.cursor() as cur:
        access = rbac.build_access(cur, int(user), "check", True)
        if not access.can("users.roles.manage") or not access.full:
            raise RuntimeError("The Super Administrator does not get every permission.")
        cur.execute("SELECT COUNT(*) FROM roles r JOIN role_permissions rp ON rp.role_id=r.id WHERE r.code='viewer'")
        if not cur.fetchone()[0]:
            raise RuntimeError("The roles have no permissions.")
        for statement in ("DELETE FROM user_roles", "DELETE FROM security_incident_events", "UPDATE audit_logs SET action='x'"):
            try:
                with connection.transaction(), connection.cursor() as inner:
                    inner.execute(statement)
            except (psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException):
                continue
            raise RuntimeError(f"The API can still run: {statement}")
    print("  roles: ok")

    import permission_registry

    with connection.cursor() as cur:
        cur.execute("SELECT code, scoped, is_dangerous, is_read_only FROM permissions")
        stored = {code: (scoped, dangerous, read_only) for code, scoped, dangerous, read_only in cur.fetchall()}
        expected = {p.code: (p.scoped, p.dangerous, p.read_only) for p in permission_registry.PERMISSIONS}
        if stored != expected:
            raise RuntimeError("The permissions of the database are not those of permission_registry.py.")
        cur.execute("""SELECT r.code, p.code FROM roles r JOIN role_permissions rp ON rp.role_id = r.id
                       JOIN permissions p ON p.id = rp.permission_id
                       WHERE r.is_system AND r.code <> 'super_admin' AND p.is_dangerous""")
        if cur.fetchall():
            raise RuntimeError("A system role has a dangerous permission.")
        for statement in ("DELETE FROM role_permissions", "INSERT INTO role_permissions (role_id, permission_id) SELECT 1, 1",
                          "UPDATE roles SET name = 'x'"):
            try:
                with connection.transaction(), connection.cursor() as inner:
                    inner.execute(statement)
            except (psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException):
                continue
            raise RuntimeError(f"The API can still run: {statement}")
    print("  access control: ok")

    app = FastAPI()
    worker = notifications.register_notification_routes(
        app, get_database_connection=connect_here, verify_token=lambda header: {"sub": header}
    )
    with connection.cursor() as cur:
        notifications.record_event(
            cur,
            "administrator_created",
            "critical",
            "migrate.py --check",
            user_id=int(user),
            ip="127.0.0.1",
            details={"username": "check"},
        )
    for _ in range(20):  # the running API may hold the worker's lock for a moment
        worker.run_once()
        if worker.started:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Another process keeps the notification worker locked.")
    print("  worker: ok")

    routes = {
        (method, route.path): route.endpoint for route in app.routes for method in getattr(route, "methods", None) or ()
    }

    def call(method: str, path: str, **values):
        answer = routes[(method, "/api/v1/notifications" + path)](authorization=user, **values)
        if not isinstance(answer, dict):  # an error response
            raise RuntimeError(f"{method} {path}: {answer.body.decode()}")
        print(f"  {method} /notifications{path}: ok")
        return answer

    filters = {
        "level": [],
        "category": [],
        "server": None,
        "since": None,
        "until": None,
        "unread_only": False,
        "unacknowledged": False,
        "limit": 50,
        "offset": 0,
    }
    found = call("GET", "", **filters)["notifications"]
    test = next(item for item in found if item["title"] == "migrate.py --check")
    notification = notifications.UUID(test["id"])
    call(
        "GET",
        "",
        **{
            **filters,
            "level": ["critical"],
            "category": ["administration"],
            "server": notification,
            "since": 0.0,
            "until": 1.0,
            "unread_only": True,
            "unacknowledged": True,
        },
    )
    messages = call("POST", "/push")["messages"]
    ids = [notifications.UUID(message["delivery_id"]) for message in messages]
    if not ids:
        raise RuntimeError("The test message did not reach the push queue.")
    call("POST", "/push/confirm", data=notifications.PushConfirmation(ids=ids))
    call("GET", "/{notification}", notification=notification)
    call("GET", "/{notification}/deliveries", notification=notification)
    call("POST", "/{notification}/read", notification=notification)
    call("POST", "/{notification}/ack", notification=notification)
    call("POST", "/read-all")
    call("GET", "/preferences")
    call("PUT", "/preferences", data=notifications.Preferences(digest="interval", digest_hours=1))
    call("PUT", "/policy", data=notifications.Policy(group_minutes=11))
    with connection.cursor() as cur:
        cur.execute("UPDATE notification_preferences SET last_digest_at = NOW() - INTERVAL '2 hours'")
        cur.execute("SELECT NOW()")
        notifications.send_digests(cur, cur.fetchone()[0])
        notifications.clean_up(cur)
        cur.execute("SELECT COUNT(*) FROM notifications WHERE event_type='digest'")
        if cur.fetchone()[0] == 0:
            raise RuntimeError("The summary was not created.")
    print("  summaries and clean-up: ok")


def main() -> int:
    parser = argparse.ArgumentParser(description="Update the ServerGuard Central database.")
    parser.add_argument("--check", action="store_true", help="try everything and keep nothing")
    parser.add_argument("--rollback", action="store_true", help="return to 1.6.0")
    arguments = parser.parse_args()
    config = load_config()

    if arguments.rollback:
        print("Backup:", backup(config))
        export_to = BACKUP_DIRECTORY / f"operations_{datetime.now():%Y-%m-%d_%H-%M-%S}.json"
        with connect(config) as connection, connection.cursor() as cur:
            roll_back(cur, export_to)
        print("Operations saved:", export_to)
        print("DONE. Install the API of version 1.6.0 now: this one does not work with the old database.")
        return 0

    if arguments.check:
        try:
            with connect(config) as connection:
                with connection.cursor() as cur:
                    print("Migrations:", ", ".join(apply(cur)) or "already applied")
                self_check(connection)
                raise CheckFinished
        except CheckFinished:
            print("CHECK PASSED. Nothing was changed in the database.")
            return 0

    with connect(config) as connection, connection.cursor() as cur:
        up_to_date = not pending(cur)
    if up_to_date:
        print("The database is already up to date.")
        return 0
    print("Backup:", backup(config))
    with connect(config) as connection, connection.cursor() as cur:
        print("Applied:", ", ".join(apply(cur)))
    print("DONE. Restart the API: systemctl restart serverguard-auth-api")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 - last resort of a command line program: report and exit
        print(f"FAILED: {type(error).__name__}: {error}", file=sys.stderr)
        print("The transaction was rolled back, the database is unchanged.", file=sys.stderr)
        raise SystemExit(1) from None
