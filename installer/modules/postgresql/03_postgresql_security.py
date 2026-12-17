
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - PostgreSQL Security Setup

Version: 1.0.0

Target:
    Ubuntu 22.04
    PostgreSQL 14+

Responsibilities:
    - Restrict PostgreSQL TCP listening to localhost.
    - Configure secure local authentication.
    - Preserve existing PostgreSQL configuration.
    - Back up configuration files before changes.
    - Restart PostgreSQL clusters and verify the result.
    - Roll back configuration if applying changes fails.

Authentication policy:
    local all postgres peer
    local all all scram-sha-256
    host  all all 127.0.0.1/32 scram-sha-256
    host  all all ::1/128      scram-sha-256

Modes:
    --apply
        Back up, configure, restart and verify.

    --verify
        Read-only verification. Makes no changes.

IMPORTANT:
    This module does not create databases or database users.
"""

import argparse
import datetime
import logging
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


VERSION = "1.0.0"

BACKUP_ROOT = Path(
    "/var/backups/serverguard/postgresql-security"
)

BEGIN_MARKER = "# BEGIN SERVERGUARD MANAGED SECURITY"
END_MARKER = "# END SERVERGUARD MANAGED SECURITY"

MANAGED_RULES = [
    "local   all   postgres                         peer",
    "local   all   all                              scram-sha-256",
    "host    all   all   127.0.0.1/32                scram-sha-256",
    "host    all   all   ::1/128                     scram-sha-256",
]


def configure_logging():
    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s [%(levelname)s] "
            "%(message)s"
        ),
    )


def log_info(message):
    logging.info(message)


def log_warning(message):
    logging.warning(message)


def log_error(message):
    logging.error(message)


def run_command(command, check=True, capture=True):
    try:
        result = subprocess.run(
            command,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Required command not found: {command[0]}"
        ) from exc

    if check and result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()

        details = stderr or stdout or (
            f"Exit code: {result.returncode}"
        )

        raise RuntimeError(
            f"Command failed: {' '.join(command)}\n"
            f"{details}"
        )

    return result


def require_root():
    if os.geteuid() != 0:
        raise RuntimeError(
            "This module must be executed as root."
        )


def require_commands():
    required = [
        "pg_lsclusters",
        "pg_conftool",
        "pg_ctlcluster",
        "psql",
        "runuser",
        "systemctl",
    ]

    missing = [
        command
        for command in required
        if shutil.which(command) is None
    ]

    if missing:
        raise RuntimeError(
            "Missing required commands: "
            + ", ".join(missing)
        )


def get_clusters():
    result = run_command(
        ["pg_lsclusters", "--no-header"]
    )

    clusters = []

    for line in result.stdout.splitlines():
        parts = line.split()

        if len(parts) < 6:
            continue

        version = parts[0]
        name = parts[1]
        port = parts[2]
        status = parts[3]
        owner = parts[4]
        data_directory = parts[5]

        clusters.append({
            "version": version,
            "name": name,
            "port": port,
            "status": status,
            "owner": owner,
            "data_directory": data_directory,
            "config_directory": (
                Path("/etc/postgresql")
                / version
                / name
            ),
        })

    if not clusters:
        raise RuntimeError(
            "No PostgreSQL clusters were found."
        )

    return clusters


def cluster_label(cluster):
    return (
        f"{cluster['version']}/"
        f"{cluster['name']}"
    )


def require_online_clusters(clusters):
    offline = [
        cluster_label(cluster)
        for cluster in clusters
        if cluster["status"].lower() != "online"
    ]

    if offline:
        raise RuntimeError(
            "All PostgreSQL clusters must be online "
            "before applying security settings. "
            "Offline clusters: "
            + ", ".join(offline)
        )


def get_config_paths(cluster):
    config_directory = cluster["config_directory"]

    postgresql_conf = (
        config_directory / "postgresql.conf"
    )

    pg_hba_conf = (
        config_directory / "pg_hba.conf"
    )

    if not postgresql_conf.is_file():
        raise RuntimeError(
            f"Configuration file not found: "
            f"{postgresql_conf}"
        )

    if not pg_hba_conf.is_file():
        raise RuntimeError(
            f"Authentication file not found: "
            f"{pg_hba_conf}"
        )

    return postgresql_conf, pg_hba_conf


def create_backup_directory():
    timestamp = datetime.datetime.now(
        datetime.timezone.utc
    ).strftime("%Y%m%d-%H%M%S")

    backup_directory = BACKUP_ROOT / timestamp

    backup_directory.mkdir(
        parents=True,
        mode=0o700,
        exist_ok=False,
    )

    os.chmod(backup_directory, 0o700)

    return backup_directory


def backup_cluster_configs(cluster, backup_directory):
    label = (
        f"{cluster['version']}-"
        f"{cluster['name']}"
    )

    destination = backup_directory / label
    destination.mkdir(mode=0o700)

    postgresql_conf, pg_hba_conf = (
        get_config_paths(cluster)
    )

    backup_postgresql = (
        destination / "postgresql.conf"
    )

    backup_hba = (
        destination / "pg_hba.conf"
    )

    shutil.copy2(
        postgresql_conf,
        backup_postgresql,
    )

    shutil.copy2(
        pg_hba_conf,
        backup_hba,
    )

    log_info(
        f"Configuration backup created: {destination}"
    )

    return {
        "postgresql_conf": postgresql_conf,
        "pg_hba_conf": pg_hba_conf,
        "backup_postgresql": backup_postgresql,
        "backup_hba": backup_hba,
    }


def atomic_write(path, content):
    path = Path(path)

    original_stat = path.stat()

    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.serverguard-",
        dir=str(path.parent),
    )

    temporary_path = Path(temporary_name)

    try:
        with os.fdopen(
            file_descriptor,
            "wb",
        ) as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.chown(
            temporary_path,
            original_stat.st_uid,
            original_stat.st_gid,
        )

        os.chmod(
            temporary_path,
            original_stat.st_mode & 0o7777,
        )

        os.replace(
            temporary_path,
            path,
        )

    except Exception:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass

        raise


def install_hba_rules(hba_path):
    original = hba_path.read_bytes()

    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(
            f"Cannot safely decode {hba_path} as UTF-8."
        ) from exc

    if (
        BEGIN_MARKER in text
        and END_MARKER not in text
    ):
        raise RuntimeError(
            "Incomplete ServerGuard managed block "
            f"found in {hba_path}. Manual inspection "
            "is required; refusing to overwrite it."
        )

    if (
        END_MARKER in text
        and BEGIN_MARKER not in text
    ):
        raise RuntimeError(
            "Unexpected ServerGuard end marker "
            f"found in {hba_path}."
        )

    if BEGIN_MARKER in text:
        start = text.index(BEGIN_MARKER)
        end = text.index(END_MARKER, start)

        end += len(END_MARKER)

        text = (
            text[:start]
            + text[end:]
        )

    managed_block = (
        BEGIN_MARKER
        + "\n"
        + "\n".join(MANAGED_RULES)
        + "\n"
        + END_MARKER
        + "\n\n"
    )

    new_text = managed_block + text.lstrip("\n")

    if not new_text.endswith("\n"):
        new_text += "\n"

    atomic_write(
        hba_path,
        new_text.encode("utf-8"),
    )


def configure_cluster(cluster):
    label = cluster_label(cluster)

    log_info(
        f"Configuring PostgreSQL cluster {label}"
    )

    run_command([
        "pg_conftool",
        cluster["version"],
        cluster["name"],
        "set",
        "listen_addresses",
        "localhost",
    ])

    _, hba_path = get_config_paths(cluster)

    install_hba_rules(hba_path)

    log_info(
        f"Secure local authentication configured "
        f"for cluster {label}"
    )


def restore_cluster_configs(backup):
    log_warning(
        "Restoring original PostgreSQL configuration..."
    )

    shutil.copy2(
        backup["backup_postgresql"],
        backup["postgresql_conf"],
    )

    shutil.copy2(
        backup["backup_hba"],
        backup["pg_hba_conf"],
    )


def restart_cluster(cluster):
    label = cluster_label(cluster)

    log_info(
        f"Restarting PostgreSQL cluster {label}"
    )

    run_command([
        "pg_ctlcluster",
        cluster["version"],
        cluster["name"],
        "restart",
    ])

    run_command([
        "pg_ctlcluster",
        cluster["version"],
        cluster["name"],
        "status",
    ])

    log_info(
        f"PostgreSQL cluster {label} is running."
    )


def query_cluster_security(cluster):
    query = (
        "SELECT "
        "current_setting('listen_addresses') "
        "|| '|' || "
        "count(*)::text "
        "FROM pg_hba_file_rules "
        "WHERE error IS NOT NULL;"
    )

    result = run_command([
        "runuser",
        "-u",
        "postgres",
        "--",
        "psql",
        "-X",
        "-A",
        "-t",
        "-d",
        "postgres",
        "-c",
        query,
    ])

    output = result.stdout.strip()

    if "|" not in output:
        raise RuntimeError(
            "Unexpected PostgreSQL verification output: "
            + output
        )

    listen_addresses, hba_errors = output.rsplit(
        "|",
        1,
    )

    return (
        listen_addresses.strip(),
        int(hba_errors.strip()),
    )


def verify_hba_managed_block(hba_path):
    text = hba_path.read_text(
        encoding="utf-8"
    )

    if not text.startswith(BEGIN_MARKER):
        return False

    if END_MARKER not in text:
        return False

    block = text.split(
        END_MARKER,
        1,
    )[0]

    for rule in MANAGED_RULES:
        if rule not in block:
            return False

    return True


def verify_cluster(cluster):
    label = cluster_label(cluster)

    log_info(
        f"Verifying PostgreSQL security: {label}"
    )

    postgresql_conf, hba_path = (
        get_config_paths(cluster)
    )

    if not verify_hba_managed_block(hba_path):
        raise RuntimeError(
            f"Managed secure pg_hba.conf rules "
            f"are missing or incomplete: {hba_path}"
        )

    listen_addresses, hba_errors = (
        query_cluster_security(cluster)
    )

    if listen_addresses != "localhost":
        raise RuntimeError(
            f"Unsafe listen_addresses for {label}: "
            f"{listen_addresses}"
        )

    if hba_errors != 0:
        raise RuntimeError(
            f"PostgreSQL reports {hba_errors} "
            f"pg_hba.conf parsing error(s) "
            f"for {label}."
        )

    run_command([
        "pg_ctlcluster",
        cluster["version"],
        cluster["name"],
        "status",
    ])

    log_info(
        f"[OK] Cluster {label} is online."
    )

    log_info(
        f"[OK] listen_addresses = {listen_addresses}"
    )

    log_info(
        "[OK] Local authentication rules are installed."
    )

    log_info(
        "[OK] pg_hba.conf has no parsing errors."
    )

    return True


def verify_all():
    log_info("=" * 64)
    log_info("SERVERGUARD - POSTGRESQL SECURITY VERIFICATION")
    log_info(f"Version: {VERSION}")
    log_info("=" * 64)

    require_root()
    require_commands()

    clusters = get_clusters()
    require_online_clusters(clusters)

    for cluster in clusters:
        verify_cluster(cluster)

    log_info("=" * 64)
    log_info("POSTGRESQL SECURITY VERIFICATION PASSED")
    log_info("=" * 64)

    return True


def apply_security():
    log_info("=" * 64)
    log_info("SERVERGUARD - POSTGRESQL SECURITY SETUP")
    log_info(f"Version: {VERSION}")
    log_info("=" * 64)

    require_root()
    require_commands()

    clusters = get_clusters()
    require_online_clusters(clusters)

    backup_directory = create_backup_directory()

    backups = {}

    try:
        # Back up every cluster before changing any cluster.
        for cluster in clusters:
            backups[cluster_label(cluster)] = (
                backup_cluster_configs(
                    cluster,
                    backup_directory,
                )
            )

        # Apply configuration to all clusters.
        for cluster in clusters:
            configure_cluster(cluster)

        # Restart and verify all clusters.
        for cluster in clusters:
            restart_cluster(cluster)

        for cluster in clusters:
            verify_cluster(cluster)

    except Exception as exc:
        log_error(
            f"Security setup failed: {exc}"
        )

        log_warning(
            "Attempting configuration rollback."
        )

        rollback_errors = []

        for cluster in clusters:
            backup = backups.get(
                cluster_label(cluster)
            )

            if backup is None:
                continue

            try:
                restore_cluster_configs(backup)
            except Exception as rollback_exc:
                rollback_errors.append(
                    f"{cluster_label(cluster)}: "
                    f"{rollback_exc}"
                )

        if not rollback_errors:
            for cluster in clusters:
                try:
                    restart_cluster(cluster)
                except Exception as rollback_exc:
                    rollback_errors.append(
                        f"{cluster_label(cluster)} restart: "
                        f"{rollback_exc}"
                    )

        if rollback_errors:
            log_error(
                "ROLLBACK INCOMPLETE. Manual inspection "
                "is required:"
            )

            for error in rollback_errors:
                log_error(error)

        else:
            log_warning(
                "Original configuration restored "
                "and PostgreSQL restarted."
            )

        log_error(
            f"Backups are available at: {backup_directory}"
        )

        raise

    log_info(
        f"Configuration backups: {backup_directory}"
    )

    log_info("=" * 64)
    log_info(
        "POSTGRESQL SECURITY SETUP COMPLETED SUCCESSFULLY"
    )
    log_info("=" * 64)

    return True


def main():
    configure_logging()

    parser = argparse.ArgumentParser(
        description=(
            "ServerGuard PostgreSQL local security setup"
        )
    )

    mode = parser.add_mutually_exclusive_group(
        required=True
    )

    mode.add_argument(
        "--apply",
        action="store_true",
        help="Apply secure local PostgreSQL settings.",
    )

    mode.add_argument(
        "--verify",
        action="store_true",
        help="Verify settings without modifying files.",
    )

    args = parser.parse_args()

    try:
        if args.verify:
            verify_all()

        elif args.apply:
            apply_security()

        return 0

    except Exception as exc:
        log_error(str(exc))
        log_error(
            "POSTGRESQL SECURITY SETUP FAILED"
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
