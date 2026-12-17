
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - PostgreSQL Service Setup

Version: 1.0.1

Purpose:
    Configure PostgreSQL systemd service.

Modes:
    Default:
        Enable PostgreSQL automatic startup.
        Start PostgreSQL if it is not running.
        Verify service state.

    --verify:
        Verify service existence, enabled state and active state.
        Does not modify the system.

Safety:
    - Ubuntu only.
    - Root privileges required for configuration.
    - Does not install or remove packages.
    - Does not modify PostgreSQL configuration.
    - Does not create databases or users.
"""

import argparse
import logging
import os
import platform
import subprocess
import sys
from datetime import datetime
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

MODULE_NAME = "POSTGRESQL SERVICE SETUP"
MODULE_VERSION = "1.0.1"

SERVICE_NAME = "postgresql.service"

SYSTEMCTL = "/usr/bin/systemctl"
PG_LSCLUSTERS = "/usr/bin/pg_lsclusters"

EXIT_SUCCESS = 0
EXIT_ERROR = 1


# ============================================================
# LOGGING
# ============================================================

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
        ],
    )

    return logging.getLogger(MODULE_NAME)


logger = setup_logging()


# ============================================================
# SYSTEM CHECKS
# ============================================================

def get_os_information():
    information = {}

    os_release = Path("/etc/os-release")

    if not os_release.exists():
        return information

    try:
        for line in os_release.read_text(
            encoding="utf-8"
        ).splitlines():

            if "=" not in line:
                continue

            key, value = line.split("=", 1)

            information[key.strip()] = (
                value.strip().strip('"').strip("'")
            )

    except OSError as error:
        logger.error(
            "Cannot read operating system information: %s",
            error,
        )

    return information


def check_ubuntu():
    information = get_os_information()

    distribution = information.get(
        "ID",
        "",
    ).lower()

    if distribution != "ubuntu":
        logger.error(
            "Unsupported operating system: %s",
            distribution or platform.system(),
        )

        logger.error(
            "This module supports Ubuntu only."
        )

        return False

    logger.info(
        "Operating system: Ubuntu %s",
        information.get("VERSION_ID", "unknown"),
    )

    return True


def check_root():
    if os.geteuid() != 0:
        logger.error(
            "Root privileges are required."
        )

        logger.error(
            "Run this module using sudo or root."
        )

        return False

    return True


def check_systemctl():
    if not Path(SYSTEMCTL).is_file():
        logger.error(
            "systemctl was not found at %s",
            SYSTEMCTL,
        )

        return False

    return True


# ============================================================
# COMMAND EXECUTION
# ============================================================

def run_command(command, description):
    logger.info("%s", description)

    logger.info(
        "Command: %s",
        " ".join(command),
    )

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

        output = (
            result.stdout.strip()
            if result.stdout.strip()
            else result.stderr.strip()
        )

        if output:
            for line in output.splitlines():
                logger.info("%s", line)

        if result.returncode != 0:
            logger.error(
                "Command failed with exit code %s.",
                result.returncode,
            )

            return False

        logger.info(
            "Command completed successfully."
        )

        return True

    except subprocess.TimeoutExpired:
        logger.error(
            "Command timed out."
        )

        return False

    except OSError as error:
        logger.error(
            "Command execution failed: %s",
            error,
        )

        return False


def get_command_output(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

        if result.returncode != 0:
            return None

        return result.stdout.strip()

    except (OSError, subprocess.TimeoutExpired):
        return None


# ============================================================
# SERVICE STATUS
# ============================================================

def check_service_exists():
    """
    Check whether PostgreSQL service is registered in systemd.
    """

    result = get_command_output([
        SYSTEMCTL,
        "show",
        SERVICE_NAME,
        "--property=LoadState",
        "--value",
    ])

    if result != "loaded":
        logger.error(
            "PostgreSQL systemd service is not loaded."
        )

        return False

    logger.info(
        "[OK] PostgreSQL systemd service exists."
    )

    return True


def check_service_enabled():
    """
    Check whether PostgreSQL starts automatically.
    """

    result = get_command_output([
        SYSTEMCTL,
        "is-enabled",
        SERVICE_NAME,
    ])

    if result != "enabled":
        logger.warning(
            "PostgreSQL automatic startup is not enabled. Status: %s",
            result or "unknown",
        )

        return False

    logger.info(
        "[OK] PostgreSQL automatic startup is enabled."
    )

    return True


def check_service_active():
    """
    Check whether PostgreSQL service is active.
    """

    result = get_command_output([
        SYSTEMCTL,
        "is-active",
        SERVICE_NAME,
    ])

    if result != "active":
        logger.warning(
            "PostgreSQL service is not active. Status: %s",
            result or "unknown",
        )

        return False

    logger.info(
        "[OK] PostgreSQL service is active."
    )

    return True


# ============================================================
# POSTGRESQL CLUSTERS
# ============================================================

def check_postgresql_clusters():
    """
    Check PostgreSQL cluster status using pg_lsclusters.

    Expected output columns:
        Ver Cluster Port Status Owner Data directory Log file

    The Status column is the fourth column (index 3).
    """

    if not Path(PG_LSCLUSTERS).is_file():
        logger.error(
            "pg_lsclusters utility was not found at %s.",
            PG_LSCLUSTERS,
        )

        return False

    output = get_command_output([
        PG_LSCLUSTERS,
    ])

    if output is None:
        logger.error(
            "Unable to read PostgreSQL cluster status."
        )

        return False

    logger.info(
        "PostgreSQL cluster status:"
    )

    lines = output.splitlines()

    for line in lines:
        logger.info("%s", line)

    if not lines:
        logger.error(
            "PostgreSQL cluster list is empty."
        )

        return False

    header = lines[0].split()

    try:
        status_index = header.index("Status")

    except ValueError:
        logger.error(
            "Cannot identify Status column in pg_lsclusters output."
        )

        return False

    cluster_rows = [
        line for line in lines[1:]
        if line.strip()
    ]

    if not cluster_rows:
        logger.error(
            "No PostgreSQL clusters were found."
        )

        return False

    active_clusters = []

    for line in cluster_rows:
        columns = line.split()

        if len(columns) <= status_index:
            logger.warning(
                "Skipping invalid cluster row: %s",
                line,
            )

            continue

        cluster_status = columns[status_index].lower()

        if cluster_status == "online":
            active_clusters.append(line)

    if not active_clusters:
        logger.error(
            "No online PostgreSQL clusters were found."
        )

        return False

    for cluster in active_clusters:
        logger.info(
            "[OK] Online PostgreSQL cluster: %s",
            cluster,
        )

    logger.info(
        "[OK] At least one PostgreSQL cluster is online."
    )

    return True


# ============================================================
# SERVICE CONFIGURATION
# ============================================================

def enable_postgresql_service():
    """
    Enable PostgreSQL automatic startup.
    """

    if check_service_enabled():
        logger.info(
            "Automatic startup is already configured."
        )

        return True

    return run_command(
        [
            SYSTEMCTL,
            "enable",
            SERVICE_NAME,
        ],
        "Enabling PostgreSQL automatic startup",
    )


def start_postgresql_service():
    """
    Start PostgreSQL if it is not active.
    """

    if check_service_active():
        logger.info(
            "PostgreSQL service is already running."
        )

        return True

    return run_command(
        [
            SYSTEMCTL,
            "start",
            SERVICE_NAME,
        ],
        "Starting PostgreSQL service",
    )


# ============================================================
# VERIFICATION
# ============================================================

def verify_postgresql_service():
    """
    Verify PostgreSQL service configuration.
    Does not modify the system.
    """

    logger.info(
        "Starting PostgreSQL service verification."
    )

    if not check_service_exists():
        return False

    enabled = check_service_enabled()

    active = check_service_active()

    clusters = check_postgresql_clusters()

    if not enabled or not active or not clusters:
        logger.error(
            "PostgreSQL service verification FAILED."
        )

        return False

    logger.info(
        "PostgreSQL service verification PASSED."
    )

    return True


# ============================================================
# SETUP
# ============================================================

def configure_postgresql_service():
    """
    Configure automatic startup and start PostgreSQL.
    """

    logger.info(
        "Checking PostgreSQL systemd service."
    )

    if not check_service_exists():
        logger.error(
            "Cannot configure a missing PostgreSQL service."
        )

        return False

    if not enable_postgresql_service():
        logger.error(
            "Failed to enable PostgreSQL automatic startup."
        )

        return False

    if not start_postgresql_service():
        logger.error(
            "Failed to start PostgreSQL."
        )

        return False

    logger.info(
        "Verifying PostgreSQL service configuration."
    )

    return verify_postgresql_service()


# ============================================================
# MAIN
# ============================================================

def print_header():
    logger.info("=" * 65)
    logger.info(
        "SERVERGUARD CENTRAL - %s",
        MODULE_NAME,
    )
    logger.info(
        "Version: %s",
        MODULE_VERSION,
    )
    logger.info(
        "Started: %s",
        datetime.now().astimezone().isoformat(),
    )
    logger.info("=" * 65)


def print_footer(success):
    logger.info("=" * 65)

    if success:
        logger.info(
            "%s COMPLETED SUCCESSFULLY",
            MODULE_NAME,
        )
    else:
        logger.error(
            "%s FAILED",
            MODULE_NAME,
        )

    logger.info("=" * 65)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Configure PostgreSQL systemd service "
            "for ServerGuard Central."
        )
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Verify PostgreSQL service state "
            "without making changes."
        ),
    )

    args = parser.parse_args()

    print_header()

    if not check_ubuntu():
        print_footer(False)
        return EXIT_ERROR

    if not check_systemctl():
        print_footer(False)
        return EXIT_ERROR

    if not args.verify and not check_root():
        print_footer(False)
        return EXIT_ERROR

    if args.verify:
        success = verify_postgresql_service()
    else:
        success = configure_postgresql_service()

    print_footer(success)

    return (
        EXIT_SUCCESS
        if success
        else EXIT_ERROR
    )


if __name__ == "__main__":
    sys.exit(main())
