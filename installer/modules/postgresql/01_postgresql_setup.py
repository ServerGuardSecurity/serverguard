
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - PostgreSQL Setup

Version: 1.0.0

Purpose:
    Install PostgreSQL Server and Client on Ubuntu.

Modes:
    Default:
        Install PostgreSQL Server and Client if they are missing.

    --verify:
        Verify that PostgreSQL Server and Client packages are installed.
        Does not install or modify anything.

Packages:
    - postgresql
    - postgresql-client

Important:
    - Ubuntu only.
    - Root privileges are required for installation.
    - Installation is idempotent.
    - Does not configure PostgreSQL authentication.
    - Does not create databases or database users.
    - Does not modify PostgreSQL configuration files.
    - Does not configure the PostgreSQL service.
    - Does not perform system upgrades.
"""

import argparse
import logging
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

MODULE_NAME = "POSTGRESQL SETUP"
MODULE_VERSION = "1.0.0"

REQUIRED_PACKAGES = [
    "postgresql",
    "postgresql-client",
]

APT_LOCK_TIMEOUT = 600
APT_UPDATE_ATTEMPTS = 5
APT_UPDATE_PAUSE = 30

LOG_FORMAT = (
    "%(asctime)s [%(levelname)s] %(message)s"
)

EXIT_SUCCESS = 0
EXIT_ERROR = 1


# ============================================================
# LOGGING
# ============================================================

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
        ],
    )

    return logging.getLogger(MODULE_NAME)


logger = setup_logging()


# ============================================================
# SYSTEM INFORMATION
# ============================================================

def get_os_information():
    """
    Read operating system information from /etc/os-release.
    """

    os_release = Path("/etc/os-release")

    if not os_release.exists():
        return {}

    information = {}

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
            "Cannot read /etc/os-release: %s",
            error,
        )

    return information


def check_ubuntu():
    """
    Ensure that the operating system is Ubuntu.
    """

    information = get_os_information()

    distribution = information.get("ID", "").lower()

    if distribution != "ubuntu":
        logger.error(
            "Unsupported operating system: %s",
            distribution or platform.system(),
        )

        logger.error(
            "This module supports Ubuntu only."
        )

        return False

    version = information.get(
        "VERSION_ID",
        "unknown",
    )

    logger.info(
        "Operating system: Ubuntu %s",
        version,
    )

    return True


def check_root():
    """
    Check root privileges.
    """

    if os.geteuid() != 0:
        logger.error(
            "Root privileges are required."
        )

        logger.error(
            "Run this module using sudo or root."
        )

        return False

    return True


# ============================================================
# COMMAND EXECUTION
# ============================================================

def run_command(command, description):
    """
    Execute a system command and log its output.
    """

    logger.info(
        "%s",
        description,
    )

    logger.info(
        "Command: %s",
        " ".join(command),
    )

    environment = os.environ.copy()

    environment["DEBIAN_FRONTEND"] = "noninteractive"

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=environment,
            bufsize=1,
        )

        if process.stdout is not None:
            for line in process.stdout:
                line = line.rstrip()

                if line:
                    logger.info("%s", line)

        return_code = process.wait()

    except FileNotFoundError:
        logger.error(
            "Command not found: %s",
            command[0],
        )

        return False

    except OSError as error:
        logger.error(
            "Failed to execute command: %s",
            error,
        )

        return False

    if return_code != 0:
        logger.error(
            "Command failed with exit code %s.",
            return_code,
        )

        return False

    logger.info(
        "Command completed successfully."
    )

    return True


# ============================================================
# PACKAGE MANAGEMENT
# ============================================================

def get_package_status(package_name):
    """
    Return the dpkg package installation status.

    Possible result:
        installed
        not-installed
    """

    command = [
        "dpkg-query",
        "-W",
        "-f=${db:Status-Status}",
        package_name,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            return "not-installed"

        status = result.stdout.strip().lower()

        if status == "installed":
            return "installed"

        return "not-installed"

    except OSError as error:
        logger.error(
            "Cannot query package %s: %s",
            package_name,
            error,
        )

        return "not-installed"


def check_required_packages():
    """
    Check installation status of required packages.

    Returns:
        Dictionary containing package statuses.
    """

    statuses = {}

    for package in REQUIRED_PACKAGES:
        status = get_package_status(package)

        statuses[package] = status

        if status == "installed":
            logger.info(
                "[OK] Package %s is installed.",
                package,
            )
        else:
            logger.warning(
                "[MISSING] Package %s is not installed.",
                package,
            )

    return statuses


def install_postgresql():
    """
    Install PostgreSQL Server and Client.

    This function does not configure the service,
    authentication, database or database users.
    """

    logger.info(
        "Checking PostgreSQL package installation..."
    )

    statuses = check_required_packages()

    missing_packages = [
        package
        for package, status in statuses.items()
        if status != "installed"
    ]

    if not missing_packages:
        logger.info(
            "PostgreSQL Server and Client are already installed."
        )

        logger.info(
            "No package installation is necessary."
        )

        return True

    logger.info(
        "Packages requiring installation: %s",
        ", ".join(missing_packages),
    )

    # --------------------------------------------------------
    # Update APT package indexes
    # --------------------------------------------------------

    logger.info(
        "Updating APT package indexes."
    )

    # The lock of the package lists is not covered by DPkg::Lock::Timeout,
    # and mirrors are sometimes unavailable for a moment.
    updated = False

    for attempt in range(1, APT_UPDATE_ATTEMPTS + 1):
        updated = run_command(
            [
                "apt-get",
                "-o",
                "DPkg::Lock::Timeout={}".format(
                    APT_LOCK_TIMEOUT
                ),
                "update",
            ],
            "APT package index update",
        )

        if updated or attempt == APT_UPDATE_ATTEMPTS:
            break

        logger.warning(
            "Trying again in %s seconds (attempt %s of %s).",
            APT_UPDATE_PAUSE,
            attempt,
            APT_UPDATE_ATTEMPTS,
        )

        time.sleep(APT_UPDATE_PAUSE)

    if not updated:
        logger.error(
            "APT package index update failed."
        )

        return False

    # --------------------------------------------------------
    # Install PostgreSQL
    # --------------------------------------------------------

    install_command = [
        "apt-get",
        "-o",
        "DPkg::Lock::Timeout={}".format(
            APT_LOCK_TIMEOUT
        ),
        "install",
        "-y",
        "--no-install-recommends",
    ] + missing_packages

    if not run_command(
        install_command,
        "Installing PostgreSQL packages",
    ):
        logger.error(
            "PostgreSQL installation failed."
        )

        return False

    # --------------------------------------------------------
    # Verify installed packages
    # --------------------------------------------------------

    logger.info(
        "Checking PostgreSQL installation result."
    )

    statuses = check_required_packages()

    missing_after_install = [
        package
        for package, status in statuses.items()
        if status != "installed"
    ]

    if missing_after_install:
        logger.error(
            "PostgreSQL installation is incomplete."
        )

        logger.error(
            "Missing packages: %s",
            ", ".join(missing_after_install),
        )

        return False

    logger.info(
        "PostgreSQL Server and Client installed successfully."
    )

    return True


# ============================================================
# POSTGRESQL VERSION
# ============================================================

def show_postgresql_version():
    """
    Display installed PostgreSQL client version.
    """

    psql_path = shutil.which("psql")

    if not psql_path:
        logger.warning(
            "psql executable was not found in PATH."
        )

        return False

    try:
        result = subprocess.run(
            [psql_path, "--version"],
            capture_output=True,
            text=True,
            check=False,
        )

        if result.returncode != 0:
            logger.warning(
                "Unable to determine PostgreSQL client version."
            )

            return False

        logger.info(
            "PostgreSQL client version: %s",
            result.stdout.strip(),
        )

        return True

    except OSError as error:
        logger.warning(
            "Version check failed: %s",
            error,
        )

        return False


# ============================================================
# VERIFICATION
# ============================================================

def verify_postgresql():
    """
    Verify that PostgreSQL Server and Client are installed.

    This verification does not check:
        - Service state.
        - Automatic service startup.
        - Authentication configuration.
        - Database existence.
        - Database users.
        - Database connectivity.
    """

    logger.info(
        "Starting PostgreSQL installation verification."
    )

    if not check_ubuntu():
        return False

    statuses = check_required_packages()

    all_installed = all(
        status == "installed"
        for status in statuses.values()
    )

    if not all_installed:
        logger.error(
            "PostgreSQL installation verification FAILED."
        )

        return False

    if not show_postgresql_version():
        logger.error(
            "PostgreSQL client verification FAILED."
        )

        return False

    if not shutil.which("pg_isready"):
        logger.warning(
            "pg_isready executable was not found."
        )

    logger.info(
        "PostgreSQL package verification PASSED."
    )

    return True


# ============================================================
# MAIN
# ============================================================

def print_header():
    logger.info("=" * 65)
    logger.info("SERVERGUARD CENTRAL - %s", MODULE_NAME)
    logger.info("Version: %s", MODULE_VERSION)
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
            "Install PostgreSQL Server and Client "
            "on Ubuntu for ServerGuard Central."
        )
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Verify PostgreSQL package installation "
            "without making changes."
        ),
    )

    args = parser.parse_args()

    print_header()

    if not check_ubuntu():
        print_footer(False)
        return EXIT_ERROR

    if args.verify:
        success = verify_postgresql()

    else:
        if not check_root():
            print_footer(False)
            return EXIT_ERROR

        if not shutil.which("apt-get"):
            logger.error(
                "apt-get was not found."
            )

            print_footer(False)
            return EXIT_ERROR

        success = install_postgresql()

        if success:
            success = verify_postgresql()

    print_footer(success)

    return (
        EXIT_SUCCESS
        if success
        else EXIT_ERROR
    )


if __name__ == "__main__":
    sys.exit(main())
