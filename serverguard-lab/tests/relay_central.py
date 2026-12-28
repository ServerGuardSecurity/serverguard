#!/usr/bin/env python3
"""A Central for the Agent Relay v2 trials (stage 4), on the host, on the lab bridge.

Runs the API of this repository on its own new database. Nothing of a real
Central is used or changed. Started by relay_v2.py; run it with the Python of
the repository's .venv (FastAPI, psycopg, cryptography):

    .venv/bin/python serverguard-lab/tests/relay_central.py --dsn postgresql://... \\
        --work /tmp/relay-lab --servers relay-a=10.77.0.20,relay-b=10.77.0.21,...

Writes into --work: pin (SHA-256 of the TLS certificate), boss (password of the
administrator), tokens.json (agent token per server), ready (when it listens).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
INSTALLER = REPOSITORY / "installer"
DATABASE = "sg_relay_lab"


def prepare_database(dsn: str, password: str, servers: dict[str, str], hasher) -> tuple[str, dict[str, str]]:
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='serverguard_app'").fetchone():
            conn.execute("CREATE ROLE serverguard_app LOGIN")
        conn.execute(f"ALTER ROLE serverguard_app PASSWORD '{password}'")
        conn.execute(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)")
        conn.execute(f"CREATE DATABASE {DATABASE}")
    boss = secrets.token_urlsafe(18)
    tokens = {name: secrets.token_urlsafe(32) for name in servers}
    with psycopg.connect(dsn, dbname=DATABASE) as conn:
        conn.execute((INSTALLER / "modules/postgresql/schema.sql").read_text(encoding="utf-8"))
        conn.execute("SELECT sg_ensure_organization()")
        conn.execute(
            """INSERT INTO users (username, email, password_hash, is_super_admin, is_active, status, super_admin_since)
               VALUES ('boss','boss@example.com',%s,TRUE,TRUE,'active',NOW() - INTERVAL '1 year')""",
            (hasher(boss),),
        )
        organization = conn.execute("SELECT id FROM organizations ORDER BY id LIMIT 1").fetchone()[0]
        center = conn.execute(
            "INSERT INTO data_centers (organization_id, name) VALUES (%s,'Lab') RETURNING id", (organization,)
        ).fetchone()[0]
        zone = conn.execute(
            "INSERT INTO network_zones (organization_id, data_center_id, name) VALUES (%s,%s,'sglab0') RETURNING id",
            (organization, center),
        ).fetchone()[0]
        for name, address in servers.items():
            server = conn.execute(
                """INSERT INTO servers (organization_id, data_center_id, network_zone_id, name, management_ip)
                   VALUES (%s,%s,%s,%s,%s) RETURNING id""",
                (organization, center, zone, name, address),
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO server_agents (server_id, agent_status, agent_token_hash) VALUES (%s,'active',%s)",
                (server, hashlib.sha256(tokens[name].encode()).hexdigest()),
            )
    return boss, tokens


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dsn", required=True, help="PostgreSQL where a database may be created")
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--servers", required=True, help="name=ip,name=ip")
    parser.add_argument("--address", default="10.77.0.1")
    parser.add_argument("--port", type=int, default=58443)
    options = parser.parse_args()

    sys.path[:0] = [str(INSTALLER / "fastapi"), str(INSTALLER)]
    os.environ["SERVERGUARD_LOG_DIR"] = str(options.work / "logs")
    os.environ["SERVERGUARD_RELAY_KEY_DIR"] = str(options.work / "relay-keys")
    from psycopg.conninfo import conninfo_to_dict

    import relay_keys
    from tests import tls

    options.work.mkdir(parents=True, exist_ok=True)
    relay_keys.init(options.work / "relay-keys")
    certificate, key, pin = tls.create(options.work / "tls", name="central", days=7)
    settings = conninfo_to_dict(options.dsn)
    config = options.work / "database.env"
    config.write_text(
        "\n".join(
            [
                f"SERVERGUARD_DB_HOST={settings.get('host', '127.0.0.1')}",
                f"SERVERGUARD_DB_PORT={settings.get('port', 5432)}",
                f"SERVERGUARD_DB_NAME={DATABASE}",
                "SERVERGUARD_DB_USER=serverguard_app",
                f"SERVERGUARD_DB_PASSWORD={settings['password']}",
                "SERVERGUARD_AUTH_SECRET=" + secrets.token_urlsafe(48),
                f"SERVERGUARD_PUBLIC_API_URL=https://{options.address}:{options.port}",
                f"SERVERGUARD_TLS_CERT_FILE={certificate}",
                f"SERVERGUARD_RELAY_KEY_DIR={options.work / 'relay-keys'}",
            ]
        ),
        encoding="utf-8",
    )
    os.chmod(config, 0o600)
    import auth_api

    auth_api.CONFIG_FILE = config
    servers = dict(item.split("=", 1) for item in options.servers.split(","))
    boss, tokens = prepare_database(options.dsn, settings["password"], servers, auth_api.password_hasher.hash)
    for name, value in (("pin", pin), ("boss", boss), ("tokens.json", json.dumps(tokens))):
        path = options.work / name
        path.write_text(value)
        os.chmod(path, 0o600)

    import uvicorn

    (options.work / "ready").write_text(f"https://{options.address}:{options.port}")
    uvicorn.run(
        auth_api.app,
        host=options.address,
        port=options.port,
        ssl_certfile=str(certificate),
        ssl_keyfile=str(key),
        log_level="warning",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
