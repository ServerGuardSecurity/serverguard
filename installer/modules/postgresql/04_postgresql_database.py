#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - PostgreSQL Database Setup

Installer module version: 1.0.1
Database schema baseline: 1.6.0
Target: Ubuntu 22.04+ / PostgreSQL 14+

This is a fresh-install installer, not a database migration runner.

Responsibilities:
    1. Verify PostgreSQL installation, service and version.
    2. Create the ServerGuard application role when absent.
    3. Create the database when absent.
    4. Ensure the application role owns the database and public schema.
    5. Execute schema.sql as serverguard_app, so created objects have
       the application role as their owner.
    6. Configure default privileges for future objects created by
       serverguard_app.
    7. Verify the complete baseline schema and application connection.
    8. Save database connection settings securely after success.

Safety:
    - Must be executed as root.
    - Never drops a database, table, schema or PostgreSQL role.
    - Never silently changes an existing role password.
    - An explicit SERVERGUARD_DB_PASSWORD intentionally changes it.
    - Refuses to apply the baseline to a non-empty existing database.
    - Use --verify for an existing installation.
    - Existing installations must be upgraded with separate migrations.
    - SQL execution stops on the first error.

Files:
    schema.sql
    /etc/serverguard/database.env
"""

import argparse
import grp
import logging
import os
import pwd
import secrets
import shutil
import string
import subprocess
import sys
import tempfile

from pathlib import Path


# ============================================================================
# CONFIGURATION
# ============================================================================

MODULE_NAME = "SERVERGUARD POSTGRESQL DATABASE SETUP"
MODULE_VERSION = "1.0.1"
EXPECTED_SCHEMA_VERSION = "1.6.0"

DATABASE_NAME = "serverguard_central"
DATABASE_USER = "serverguard_app"

DATABASE_HOST = "127.0.0.1"
DATABASE_PORT = 5432

POSTGRES_SERVICE = "postgresql"

SQL_FILE = Path(__file__).resolve().with_name("schema.sql")

CONFIG_DIRECTORY = Path("/etc/serverguard")
CONFIG_FILE = CONFIG_DIRECTORY / "database.env"

APPLICATION_GROUP = "serverguard"

REQUIRED_TABLES = {
    "schema_versions",
    "users",
    "user_emails",
    "user_mfa",
    "organizations",
    "organization_members",
    "roles",
    "permissions",
    "user_roles",
    "role_permissions",
    "sessions",
    "session_refresh_tokens",
    "login_attempts",
    "password_reset_tokens",
    "data_centers",
    "network_zones",
    "network_subnets",
    "network_gateways",
    "server_groups",
    "servers",
    "vpn_networks",
    "vpn_peers",
    "vpn_access_policies",
    "server_agents",
    "server_agent_enrollment_tokens",
    "server_agent_heartbeats",
    "server_telemetry_latest",
    "server_telemetry_history",
    "api_tokens",
    "security_events",
    "audit_logs",
    "account_security_events",
    "system_settings",
    "admin_invitations",
    "admin_access_grants",
    "notifications",
    "notification_events",
    "notification_servers",
    "notification_recipients",
    "notification_deliveries",
    "notification_preferences",
    "idempotency_keys",
}


# ============================================================================
# LOGGING
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("serverguard.postgresql.database")


# ============================================================================
# GENERAL HELPERS
# ============================================================================

def log_header():
    logger.info("=" * 72)
    logger.info(MODULE_NAME)
    logger.info("Installer module version: %s", MODULE_VERSION)
    logger.info("Expected schema version: %s", EXPECTED_SCHEMA_VERSION)
    logger.info("=" * 72)


def require_root():
    if os.geteuid() != 0:
        raise RuntimeError("This module must be executed as root.")


def command_exists(command):
    return shutil.which(command) is not None


def run_command(
    command,
    input_text=None,
    check=True,
    capture_output=True,
    environment=None,
):
    result = subprocess.run(
        command,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        env=environment,
        check=False,
    )

    if check and result.returncode != 0:
        error = result.stderr.strip() if result.stderr else ""
        raise RuntimeError(
            "Command failed: {}\n{}".format(" ".join(command), error)
        )

    return result


def sql_identifier(value):
    """Quote a PostgreSQL identifier safely."""
    return '"' + value.replace('"', '""') + '"'


def sql_literal(value):
    """Quote a PostgreSQL string literal safely."""
    return "'" + value.replace("'", "''") + "'"


# ============================================================================
# POSTGRESQL COMMAND EXECUTION
# ============================================================================

def run_as_postgres(arguments, input_text=None, check=True):
    command = [
        "runuser",
        "-u",
        "postgres",
        "--",
        "psql",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
    ]
    command.extend(arguments)
    return run_command(command, input_text=input_text, check=check)


def postgres_query(sql, database="postgres"):
    result = run_as_postgres([
        "-d", database,
        "-At",
        "-c", sql,
    ])
    return result.stdout.strip()


def run_as_application(arguments, password, check=True):
    """
    Execute psql over TCP as serverguard_app.

    The password is supplied through a child-process environment only.
    It is never placed in command-line arguments or logged.
    """
    environment = os.environ.copy()
    environment["PGPASSWORD"] = password
    command = [
        "psql",
        "-X",
        "-h", DATABASE_HOST,
        "-p", str(DATABASE_PORT),
        "-U", DATABASE_USER,
        "-d", DATABASE_NAME,
        "-v", "ON_ERROR_STOP=1",
    ]
    command.extend(arguments)

    try:
        result = subprocess.run(
            command,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    finally:
        environment.pop("PGPASSWORD", None)

    if check and result.returncode != 0:
        raise RuntimeError(
            "Application-role PostgreSQL command failed:\n{}".format(
                result.stderr.strip()
            )
        )
    return result


# ============================================================================
# POSTGRESQL VALIDATION
# ============================================================================

def check_dependencies():
    logger.info("Checking required system utilities...")
    for command in ("psql", "runuser", "runuser", "systemctl"):
        if not command_exists(command):
            raise RuntimeError("Required command not found: {}".format(command))
    logger.info("[OK] Required utilities are available.")


def check_postgresql_service():
    logger.info("Checking PostgreSQL service...")

    active = run_command(
        ["systemctl", "is-active", POSTGRES_SERVICE],
        check=False,
    )
    if active.returncode != 0:
        raise RuntimeError("PostgreSQL service is not active.")

    enabled = run_command(
        ["systemctl", "is-enabled", POSTGRES_SERVICE],
        check=False,
    )
    if enabled.returncode != 0:
        raise RuntimeError("PostgreSQL service is not enabled at startup.")

    logger.info("[OK] PostgreSQL service is active and enabled.")


def check_postgresql_version():
    logger.info("Checking PostgreSQL version...")
    result = run_as_postgres([
        "-d", "postgres",
        "-Atc", "SHOW server_version_num;",
    ])

    try:
        version_number = int(result.stdout.strip())
    except (ValueError, AttributeError):
        raise RuntimeError("Unable to determine PostgreSQL server version.")

    major_version = version_number // 10000
    if major_version < 14:
        raise RuntimeError(
            "PostgreSQL 14 or newer is required. Detected: {}".format(
                major_version
            )
        )

    logger.info("[OK] PostgreSQL major version: %s", major_version)


# ============================================================================
# ROLE AND PASSWORD
# ============================================================================

def role_exists():
    result = postgres_query(
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = "
        + sql_literal(DATABASE_USER) + ");"
    )
    return result == "t"


def generate_database_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(48))


def create_database_role(password):
    logger.info("Creating PostgreSQL application role...")
    role_sql = """
    CREATE ROLE {role}
        LOGIN
        PASSWORD {password}
        NOSUPERUSER
        NOCREATEDB
        NOCREATEROLE
        NOREPLICATION
        NOBYPASSRLS;
    """.format(
        role=sql_identifier(DATABASE_USER),
        password=sql_literal(password),
    )
    run_as_postgres(["-d", "postgres"], input_text=role_sql)
    logger.info("[OK] PostgreSQL application role created.")


def read_existing_password():
    """
    Read the current password from database.env without executing the file.
    Supports both SERVERGUARD_DB_PASSWORD and legacy DB_PASSWORD.
    """
    if not CONFIG_FILE.is_file():
        raise RuntimeError(
            "Database configuration file is missing: {}".format(CONFIG_FILE)
        )

    config = {}
    for raw_line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        config[key.strip()] = value.strip()

    password = (
        config.get("SERVERGUARD_DB_PASSWORD")
        or config.get("DB_PASSWORD")
    )
    if not password:
        raise RuntimeError(
            "No DB_PASSWORD or SERVERGUARD_DB_PASSWORD was found in "
            "database.env."
        )
    return password


def prepare_database_password():
    """
    Existing role:
        Reuse database.env unless an explicit password was supplied.

    Explicit SERVERGUARD_DB_PASSWORD:
        Intentionally set the PostgreSQL role password.

    New role:
        Generate a cryptographically secure random password.
    """
    supplied_password = os.environ.get("SERVERGUARD_DB_PASSWORD")

    if supplied_password:
        if len(supplied_password) < 24:
            raise RuntimeError(
                "SERVERGUARD_DB_PASSWORD must contain at least 24 characters."
            )

        if role_exists():
            logger.warning(
                "Explicit SERVERGUARD_DB_PASSWORD supplied: changing "
                "the password of the existing PostgreSQL role."
            )
            run_as_postgres(
                ["-d", "postgres"],
                input_text=(
                    "ALTER ROLE {} WITH PASSWORD {};\n".format(
                        sql_identifier(DATABASE_USER),
                        sql_literal(supplied_password),
                    )
                ),
            )
        else:
            create_database_role(supplied_password)

        return supplied_password

    if role_exists():
        if not CONFIG_FILE.is_file():
            raise RuntimeError(
                "The PostgreSQL role already exists but database.env is "
                "missing. Restore database.env or explicitly supply "
                "SERVERGUARD_DB_PASSWORD."
            )
        return read_existing_password()

    password = generate_database_password()
    create_database_role(password)
    return password


# ============================================================================
# DATABASE CREATION AND OWNERSHIP
# ============================================================================

def database_exists():
    result = postgres_query(
        "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = "
        + sql_literal(DATABASE_NAME) + ");"
    )
    return result == "t"


def create_database():
    logger.info("Checking database '%s'...", DATABASE_NAME)

    if database_exists():
        logger.info("[OK] Database already exists.")
        return False

    database_sql = """
    CREATE DATABASE {database}
        OWNER {owner}
        ENCODING 'UTF8'
        TEMPLATE template0;
    """.format(
        database=sql_identifier(DATABASE_NAME),
        owner=sql_identifier(DATABASE_USER),
    )
    run_as_postgres(["-d", "postgres"], input_text=database_sql)
    logger.info("[OK] Database created.")
    return True


def configure_database_permissions():
    logger.info("Configuring database ownership and permissions...")

    database_sql = """
    ALTER DATABASE {database} OWNER TO {owner};
    GRANT CONNECT, TEMPORARY ON DATABASE {database} TO {owner};
    ALTER DATABASE {database} SET timezone TO 'UTC';
    """.format(
        database=sql_identifier(DATABASE_NAME),
        owner=sql_identifier(DATABASE_USER),
    )
    run_as_postgres(["-d", "postgres"], input_text=database_sql)

    schema_sql = """
    ALTER SCHEMA public OWNER TO {owner};
    GRANT USAGE, CREATE ON SCHEMA public TO {owner};
    """.format(owner=sql_identifier(DATABASE_USER))
    run_as_postgres(["-d", DATABASE_NAME], input_text=schema_sql)

    logger.info("[OK] Database and public schema ownership configured.")


def public_table_count():
    result = postgres_query(
        """
        SELECT COUNT(*)
        FROM pg_tables
        WHERE schemaname = 'public';
        """,
        database=DATABASE_NAME,
    )
    return int(result)


def refuse_nonempty_database_for_fresh_install():
    """
    Baseline SQL is only for an empty database. Never replay it on an
    existing installation: CREATE TABLE IF NOT EXISTS is not migration.
    """
    count = public_table_count()
    if count:
        raise RuntimeError(
            "Refusing to apply the initial-install schema to a database "
            "that already contains {} public tables. No tables or data "
            "were deleted. Run this module with --verify for an existing "
            "1.6.0 installation, or use the separate migration mechanism "
            "for an older installation.".format(count)
        )


# ============================================================================
# DATABASE CONFIGURATION FILE
# ============================================================================

def save_database_configuration(password):
    logger.info("Saving database configuration...")

    CONFIG_DIRECTORY.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_DIRECTORY, 0o750)

    config_content = """# ServerGuard Central PostgreSQL configuration
# Generated by 04_postgresql_database.py

SERVERGUARD_DB_HOST={host}
SERVERGUARD_DB_PORT={port}
SERVERGUARD_DB_NAME={database}
SERVERGUARD_DB_USER={user}
SERVERGUARD_DB_PASSWORD={password}
SERVERGUARD_DB_SSLMODE=disable
""".format(
        host=DATABASE_HOST,
        port=DATABASE_PORT,
        database=DATABASE_NAME,
        user=DATABASE_USER,
        password=password,
    )

    fd, temporary_path = tempfile.mkstemp(
        prefix=".database.",
        dir=str(CONFIG_DIRECTORY),
        text=True,
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as config_file:
            config_file.write(config_content)
            config_file.flush()
            os.fsync(config_file.fileno())

        os.chmod(temporary_path, 0o600)

        try:
            group = grp.getgrnam(APPLICATION_GROUP)
            os.chown(
                temporary_path,
                pwd.getpwnam("root").pw_uid,
                group.gr_gid,
            )
            os.chmod(temporary_path, 0o640)
            logger.info(
                "Configuration readable by root and group '%s'.",
                APPLICATION_GROUP,
            )
        except KeyError:
            logger.warning(
                "Group '%s' does not exist; configuration remains "
                "accessible only to root.",
                APPLICATION_GROUP,
            )

        os.replace(temporary_path, CONFIG_FILE)

        # Keep the containing directory and final file permissions explicit.
        os.chmod(CONFIG_FILE, 0o640 if _application_group_exists() else 0o600)

    except Exception:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)
        raise

    logger.info("[OK] Database configuration saved: %s", CONFIG_FILE)


def _application_group_exists():
    try:
        grp.getgrnam(APPLICATION_GROUP)
        return True
    except KeyError:
        return False


# ============================================================================
# SQL SCHEMA INSTALLATION
# ============================================================================

def validate_sql_file():
    logger.info("Checking SQL schema file...")

    if not SQL_FILE.is_file():
        raise RuntimeError("SQL schema file not found: {}".format(SQL_FILE))
    if not os.access(SQL_FILE, os.R_OK):
        raise RuntimeError("SQL schema file is not readable: {}".format(SQL_FILE))
    if SQL_FILE.stat().st_size == 0:
        raise RuntimeError("SQL schema file is empty.")

    logger.info("[OK] SQL schema found: %s", SQL_FILE)


def install_schema(password):
    logger.info("=" * 72)
    logger.info("Installing ServerGuard schema as '%s'...", DATABASE_USER)
    logger.info("=" * 72)

    validate_sql_file()

    # Objects created by schema.sql are owned by serverguard_app, not postgres.
    run_as_application(
        ["-f", str(SQL_FILE)],
        password=password,
    )
    logger.info("[OK] SQL schema executed successfully.")


def configure_schema_object_permissions():
    """
    Set default privileges for future objects created by serverguard_app.
    The schema itself is installed as serverguard_app, so ownership is
    consistent. This does not grant the application role superuser rights.
    """
    logger.info("Configuring application default object privileges...")

    permissions_sql = """
    ALTER DEFAULT PRIVILEGES
        FOR ROLE {role}
        IN SCHEMA public
        GRANT ALL PRIVILEGES ON TABLES TO {role};

    ALTER DEFAULT PRIVILEGES
        FOR ROLE {role}
        IN SCHEMA public
        GRANT ALL PRIVILEGES ON SEQUENCES TO {role};
    """.format(role=sql_identifier(DATABASE_USER))

    run_as_postgres(
        ["-d", DATABASE_NAME],
        input_text=permissions_sql,
    )
    logger.info("[OK] Default object privileges configured.")


# ============================================================================
# DATABASE VERIFICATION
# ============================================================================

def verify_database_owner():
    owner = postgres_query(
        """
        SELECT pg_get_userbyid(datdba)
        FROM pg_database
        WHERE datname = {};
        """.format(sql_literal(DATABASE_NAME))
    )

    if owner != DATABASE_USER:
        raise RuntimeError(
            "Incorrect database owner. Expected '{}', got '{}'.".format(
                DATABASE_USER, owner
            )
        )

    logger.info("[OK] Database owner verified.")


def verify_public_schema_owner():
    owner = postgres_query(
        """
        SELECT pg_get_userbyid(nspowner)
        FROM pg_namespace
        WHERE nspname = 'public';
        """,
        database=DATABASE_NAME,
    )

    if owner != DATABASE_USER:
        raise RuntimeError(
            "Incorrect public schema owner. Expected '{}', got '{}'.".format(
                DATABASE_USER, owner
            )
        )

    logger.info("[OK] Public schema owner verified.")


def verify_required_tables():
    logger.info("Verifying required ServerGuard tables...")

    result = run_as_postgres([
        "-d", DATABASE_NAME,
        "-At",
        "-c",
        """
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'public'
        ORDER BY tablename;
        """,
    ])

    existing_tables = {
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    }

    missing_tables = sorted(REQUIRED_TABLES - existing_tables)
    if missing_tables:
        raise RuntimeError(
            "Required database tables are missing:\n{}".format(
                "\n".join("- " + table for table in missing_tables)
            )
        )

    logger.info(
        "[OK] All %d required tables exist.",
        len(REQUIRED_TABLES),
    )
    logger.info("Total public tables: %d", len(existing_tables))

    if len(existing_tables) != len(REQUIRED_TABLES):
        logger.warning(
            "The database contains %d public tables; the baseline "
            "requires at least %d. Extra tables were not removed.",
            len(existing_tables),
            len(REQUIRED_TABLES),
        )


def verify_schema_version():
    result = postgres_query(
        """
        SELECT COUNT(*)
        FROM schema_versions
        WHERE version = {};
        """.format(sql_literal(EXPECTED_SCHEMA_VERSION)),
        database=DATABASE_NAME,
    )

    if result != "1":
        raise RuntimeError(
            "Expected schema version {} was not registered exactly once."
            .format(EXPECTED_SCHEMA_VERSION)
        )

    logger.info(
        "[OK] Schema version %s verified.",
        EXPECTED_SCHEMA_VERSION,
    )


def verify_application_connection(password):
    logger.info("Testing application database connection...")

    result = run_as_application(
        [
            "-At",
            "-c",
            "SELECT current_database() || '|' || current_user;",
        ],
        password=password,
    )

    expected = "{}|{}".format(DATABASE_NAME, DATABASE_USER)
    if result.stdout.strip() != expected:
        raise RuntimeError(
            "Unexpected application connection result: {}".format(
                result.stdout.strip()
            )
        )

    logger.info("[OK] Application role connected successfully.")


def verify_installation(password):
    verify_database_owner()
    verify_public_schema_owner()
    verify_required_tables()
    verify_schema_version()
    verify_application_connection(password)


# ============================================================================
# INSTALLATION
# ============================================================================

def install():
    log_header()

    require_root()
    check_dependencies()
    check_postgresql_service()
    check_postgresql_version()
    validate_sql_file()

    password = prepare_database_password()

    create_database()
    configure_database_permissions()

    # Never replay a baseline on a non-empty database.
    refuse_nonempty_database_for_fresh_install()

    install_schema(password)
    configure_schema_object_permissions()

    # Verify before writing the application configuration file.
    verify_installation(password)
    save_database_configuration(password)

    logger.info("=" * 72)
    logger.info("SERVERGUARD DATABASE INSTALLATION SUCCESSFUL")
    logger.info("=" * 72)
    logger.info("Database: %s", DATABASE_NAME)
    logger.info("Database user: %s", DATABASE_USER)
    logger.info("PostgreSQL host: %s", DATABASE_HOST)
    logger.info("PostgreSQL port: %s", DATABASE_PORT)
    logger.info("Configuration: %s", CONFIG_FILE)
    logger.info("Schema version: %s", EXPECTED_SCHEMA_VERSION)
    logger.info("=" * 72)


# ============================================================================
# VERIFICATION MODE
# ============================================================================

def verify():
    log_header()

    require_root()
    check_dependencies()
    check_postgresql_service()
    check_postgresql_version()

    if not role_exists():
        raise RuntimeError(
            "PostgreSQL role '{}' does not exist.".format(DATABASE_USER)
        )
    if not database_exists():
        raise RuntimeError(
            "Database '{}' does not exist.".format(DATABASE_NAME)
        )
    if not CONFIG_FILE.is_file():
        raise RuntimeError(
            "Database configuration file is missing: {}".format(CONFIG_FILE)
        )

    password = read_existing_password()
    verify_installation(password)

    logger.info("=" * 72)
    logger.info("SERVERGUARD DATABASE VERIFICATION SUCCESSFUL")
    logger.info("=" * 72)


# ============================================================================
# DRY RUN
# ============================================================================

def dry_run():
    log_header()

    require_root()
    check_dependencies()
    check_postgresql_service()
    check_postgresql_version()
    validate_sql_file()

    logger.info("[DRY RUN] No database changes were made.")
    logger.info("Database: %s", DATABASE_NAME)
    logger.info("Application role: %s", DATABASE_USER)
    logger.info("Expected schema: %s", EXPECTED_SCHEMA_VERSION)
    logger.info("Required tables: %d", len(REQUIRED_TABLES))
    logger.info("SQL schema: %s", SQL_FILE)


# ============================================================================
# MAIN
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="ServerGuard Central PostgreSQL database installer."
    )

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Verify an existing database installation.",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Check prerequisites without modifying PostgreSQL.",
    )

    args = parser.parse_args()

    try:
        if args.verify:
            verify()
        elif args.dry_run:
            dry_run()
        else:
            install()
        return 0

    except KeyboardInterrupt:
        logger.error("Installation interrupted by user.")
        return 130

    except Exception as error:
        logger.error("=" * 72)
        logger.error("SERVERGUARD DATABASE SETUP FAILED")
        logger.error("%s", error)
        logger.error("=" * 72)
        return 1


if __name__ == "__main__":
    sys.exit(main())
