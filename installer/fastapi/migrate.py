#!/usr/bin/env python3
"""Update the Central database. Run as root on Central, with the API's Python:

    cd /opt/serverguard/installer/fastapi
    .venv/bin/python migrate.py --check    # try everything, keep nothing
    .venv/bin/python migrate.py            # backup, then update

--check runs the migration and the new queries on the real database inside one
transaction and then rolls it back. Other requests wait for that moment, as
they do during the update itself.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psycopg

CONFIG_FILE = Path("/etc/serverguard/database.env")
BACKUP_DIRECTORY = Path("/var/backups/serverguard")
MIGRATIONS = [("1.5.0", "migration_1.5.0_notifications.sql"), ("1.6.0", "migration_1.6.0_security.sql")]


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
    return psycopg.connect(
        host=config["SERVERGUARD_DB_HOST"], port=int(config["SERVERGUARD_DB_PORT"]),
        dbname=config["SERVERGUARD_DB_NAME"], user=config["SERVERGUARD_DB_USER"],
        password=config["SERVERGUARD_DB_PASSWORD"], sslmode=config.get("SERVERGUARD_DB_SSLMODE", "disable"),
        connect_timeout=5)


def backup(config: dict[str, str]) -> Path:
    BACKUP_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = BACKUP_DIRECTORY / f"{config['SERVERGUARD_DB_NAME']}_{datetime.now():%Y-%m-%d_%H-%M-%S}.dump"
    os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    subprocess.run(
        ["pg_dump", "--format=custom", "--file", str(target), "--host", config["SERVERGUARD_DB_HOST"],
         "--port", config["SERVERGUARD_DB_PORT"], "--username", config["SERVERGUARD_DB_USER"],
         config["SERVERGUARD_DB_NAME"]],
        check=True, env={**os.environ, "PGPASSWORD": config["SERVERGUARD_DB_PASSWORD"]})
    return target


def apply(cur) -> list[str]:
    cur.execute("SET LOCAL lock_timeout = '15s'")  # do not hold up the API forever
    cur.execute("SELECT version FROM schema_versions")
    installed = {row[0] for row in cur.fetchall()}
    applied = []
    for version, name in MIGRATIONS:
        if version not in installed:
            cur.execute((Path(__file__).resolve().parent / name).read_text(encoding="utf-8"))
            applied.append(version)
    return applied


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

    app = FastAPI()
    worker = notifications.register_notification_routes(
        app, get_database_connection=connect_here, verify_token=lambda header: {"sub": header})
    with connection.cursor() as cur:
        notifications.record_event(cur, "administrator_created", "critical", "migrate.py --check",
                                   user_id=int(user), ip="127.0.0.1", details={"username": "check"})
    for _ in range(20):  # the running API may hold the worker's lock for a moment
        worker.run_once()
        if worker.started:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("Another process keeps the notification worker locked.")
    print("  worker: ok")

    routes = {(method, route.path): route.endpoint for route in app.routes
              for method in getattr(route, "methods", None) or ()}

    def call(method: str, path: str, **values):
        answer = routes[(method, "/api/v1/notifications" + path)](authorization=user, **values)
        if not isinstance(answer, dict):  # an error response
            raise RuntimeError(f"{method} {path}: {answer.body.decode()}")
        print(f"  {method} /notifications{path}: ok")
        return answer

    filters = {"level": [], "category": [], "server": None, "since": None, "until": None,
               "unread_only": False, "unacknowledged": False, "limit": 50, "offset": 0}
    found = call("GET", "", **filters)["notifications"]
    test = next(item for item in found if item["title"] == "migrate.py --check")
    notification = notifications.UUID(test["id"])
    call("GET", "", **{**filters, "level": ["critical"], "category": ["administration"], "server": notification,
                       "since": 0.0, "until": 1.0, "unread_only": True, "unacknowledged": True})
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
    arguments = parser.parse_args()
    config = load_config()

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
        cur.execute("SELECT version FROM schema_versions")
        installed = {row[0] for row in cur.fetchall()}
    if all(version in installed for version, _ in MIGRATIONS):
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
    except Exception as error:
        print(f"FAILED: {type(error).__name__}: {error}", file=sys.stderr)
        print("The transaction was rolled back, the database is unchanged.", file=sys.stderr)
        raise SystemExit(1)
