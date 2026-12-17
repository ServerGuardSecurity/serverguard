
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Installer
WireGuard Module 02: Server Package Setup

Purpose:
    Install WireGuard packages on Ubuntu.

Packages:
    - wireguard
    - wireguard-tools

Safety:
    - Dry-run is the default mode.
    - Real installation requires --apply.
    - Does not upgrade already installed packages.
    - Does not permit package removals.
    - Checks PostgreSQL and SSH before and after installation.
    - Does not require Central API to be installed yet.
    - Does not modify SSH, PostgreSQL or Central configuration.
    - Does not create private/public keys.
    - Does not create wg0.conf.
    - Does not create or start the wg0 interface.
    - Does not change firewall or routing rules.

Interface:
    run(options=None) -> bool
"""

import argparse
import hashlib
import logging
import os
import platform
import shutil
import subprocess
import sys

from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

MODULE_NAME = "WireGuard Server Package Setup"
MODULE_VERSION = "1.0.2"

REQUIRED_PACKAGES = (
    "wireguard",
    "wireguard-tools",
)

REQUIRED_COMMANDS = (
    "apt-get",
    "dpkg-query",
    "systemctl",
    "ss",
    "ip",
)

PROTECTED_SERVICES = (
    "postgresql",
    "ssh",
)

WIREGUARD_CONFIG_DIR = Path("/etc/wireguard")
WIREGUARD_CONFIG_FILE = WIREGUARD_CONFIG_DIR / "wg0.conf"

logger = logging.getLogger(
    "serverguard.installer.wireguard.server_setup"
)


# ============================================================
# LOGGING
# ============================================================

def log_success(message, *args):
    logger.info("[OK] " + message, *args)


def log_warning(message, *args):
    logger.warning("[WARNING] " + message, *args)


def log_error(message, *args):
    logger.error("[ERROR] " + message, *args)


def log_info(message, *args):
    logger.info("[INFO] " + message, *args)


# ============================================================
# COMMAND EXECUTION
# ============================================================

def execute_command(command, timeout=120):
    """
    Execute a command without using a shell.

    Returns:
        subprocess.CompletedProcess or None
    """

    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={
                **os.environ,
                "DEBIAN_FRONTEND": "noninteractive",
            },
        )

    except subprocess.TimeoutExpired:
        log_error(
            "Command timed out: %s",
            " ".join(command),
        )

    except FileNotFoundError:
        log_error(
            "Command not found: %s",
            command[0],
        )

    except OSError as error:
        log_error(
            "Cannot execute command %s: %s",
            command[0],
            error,
        )

    return None


# ============================================================
# BASIC ENVIRONMENT CHECKS
# ============================================================

def check_root():
    """Require root privileges."""

    if os.geteuid() != 0:
        log_error("This module must be executed as root.")
        return False

    log_success("Root privileges confirmed.")
    return True


def check_ubuntu():
    """Verify Ubuntu operating system."""

    release_file = Path("/etc/os-release")

    if not release_file.is_file():
        log_error("/etc/os-release does not exist.")
        return False

    information = {}

    try:
        for line in release_file.read_text(
            encoding="utf-8"
        ).splitlines():

            if "=" not in line:
                continue

            key, value = line.split("=", 1)

            information[key.strip()] = (
                value.strip().strip('"').strip("'")
            )

    except OSError as error:
        log_error(
            "Cannot read operating system information: %s",
            error,
        )
        return False

    distribution = information.get("ID", "").lower()
    version = information.get("VERSION_ID", "unknown")

    log_info(
        "Operating system: %s",
        information.get("PRETTY_NAME", platform.platform()),
    )

    if distribution != "ubuntu":
        log_error("Only Ubuntu is supported.")
        return False

    log_success(
        "Ubuntu detected. Version: %s",
        version,
    )

    return True


def check_required_commands():
    """Verify required system utilities."""

    missing = []

    for command in REQUIRED_COMMANDS:
        command_path = shutil.which(command)

        if command_path:
            log_success(
                "%s found: %s",
                command,
                command_path,
            )
        else:
            log_error(
                "Required command is missing: %s",
                command,
            )
            missing.append(command)

    if missing:
        log_error(
            "Missing commands: %s",
            ", ".join(missing),
        )
        return False

    return True


# ============================================================
# PROTECTED SERVICES
# ============================================================

def get_service_state(service):
    """Return active/inactive/unknown for a systemd service."""

    result = execute_command(
        ["systemctl", "is-active", service],
        timeout=15,
    )

    if result is None:
        return "unknown"

    state = result.stdout.strip()

    if state:
        return state

    if result.returncode != 0:
        return "inactive"

    return "unknown"


def check_protected_services():
    """
    Verify PostgreSQL and SSH before package installation.

    Central API is intentionally not checked here because
    Backend deployment is a later installation stage.
    """

    all_active = True

    for service in PROTECTED_SERVICES:
        state = get_service_state(service)

        if state == "active":
            log_success(
                "Protected service %s is active.",
                service,
            )
        else:
            log_error(
                "Protected service %s is not active. State: %s",
                service,
                state,
            )
            all_active = False

    return all_active


def check_postgresql_connection():
    """Verify PostgreSQL accepts local connections."""

    pg_isready = shutil.which("pg_isready")

    if not pg_isready:
        log_error("pg_isready command is not available.")
        return False

    result = execute_command(
        [pg_isready],
        timeout=15,
    )

    if result is not None and result.returncode == 0:
        log_success(
            "PostgreSQL is accepting connections."
        )
        return True

    log_error(
        "PostgreSQL is not accepting connections."
    )
    return False


def check_ssh_configuration():
    """Verify SSH configuration syntax."""

    sshd = shutil.which("sshd")

    if not sshd:
        possible_path = Path("/usr/sbin/sshd")

        if possible_path.is_file():
            sshd = str(possible_path)

    if not sshd:
        log_error("sshd command is not available.")
        return False

    result = execute_command(
        [sshd, "-t"],
        timeout=15,
    )

    if result is not None and result.returncode == 0:
        log_success("SSH configuration syntax is valid.")
        return True

    log_error(
        "SSH configuration validation failed: %s",
        result.stderr.strip() if result else "Unknown error",
    )

    return False


def verify_protected_services():
    """Run all post-installation protection checks."""

    logger.info("=" * 64)
    logger.info("PROTECTED SERVICES VERIFICATION")
    logger.info("=" * 64)

    checks = (
        (
            "PostgreSQL service",
            lambda: get_service_state("postgresql") == "active",
        ),
        (
            "PostgreSQL connection",
            check_postgresql_connection,
        ),
        (
            "SSH service",
            lambda: get_service_state("ssh") == "active",
        ),
        (
            "SSH configuration",
            check_ssh_configuration,
        ),
    )

    failed = []

    for name, check_function in checks:
        try:
            if not check_function():
                failed.append(name)
                log_error(
                    "Protected check failed: %s",
                    name,
                )

        except Exception:
            failed.append(name)
            logger.exception(
                "Unexpected error checking %s",
                name,
            )

    if failed:
        log_error(
            "Protected services verification FAILED."
        )

        for name in failed:
            log_error("Failed: %s", name)

        return False

    log_success(
        "All protected services remain operational."
    )

    return True


# ============================================================
# PACKAGE STATUS
# ============================================================

def is_package_installed(package):
    """Check Debian package installation status."""

    result = execute_command(
        [
            "dpkg-query",
            "-W",
            "-f=${db:Status-Status}",
            package,
        ],
        timeout=15,
    )

    return (
        result is not None
        and result.returncode == 0
        and result.stdout.strip() == "installed"
    )


def get_installed_packages():
    """Return required packages that are not installed."""

    missing = []

    for package in REQUIRED_PACKAGES:
        if is_package_installed(package):
            log_success(
                "Package %s is already installed.",
                package,
            )
        else:
            log_info(
                "Package %s is not installed.",
                package,
            )
            missing.append(package)

    return missing


# ============================================================
# CONFIGURATION SNAPSHOT
# ============================================================

def get_file_hash(path):
    """Return SHA-256 hash of a file or None if it does not exist."""

    if not path.is_file():
        return None

    try:
        digest = hashlib.sha256()

        with path.open("rb") as file:
            for chunk in iter(
                lambda: file.read(65536),
                b"",
            ):
                digest.update(chunk)

        return digest.hexdigest()

    except OSError as error:
        log_error(
            "Cannot calculate hash of %s: %s",
            path,
            error,
        )
        raise


# ============================================================
# APT SIMULATION
# ============================================================

def simulate_installation(packages):
    """
    Simulate package installation.

    Prevents:
        - Package removals.
        - Upgrades of already installed packages.
    """

    if not packages:
        log_success(
            "All required WireGuard packages are already installed."
        )
        return True

    command = [
        "apt-get",
        "-s",
        "install",
        "--no-upgrade",
        "--no-remove",
        "--no-install-recommends",
        *packages,
    ]

    logger.info("=" * 64)
    logger.info("APT INSTALLATION SIMULATION")
    logger.info("=" * 64)

    log_info(
        "Command: %s",
        " ".join(command),
    )

    result = execute_command(
        command,
        timeout=180,
    )

    if result is None:
        return False

    if result.stdout.strip():
        for line in result.stdout.splitlines():
            logger.info("[APT] %s", line)

    if result.stderr.strip():
        for line in result.stderr.splitlines():
            logger.warning("[APT] %s", line)

    if result.returncode != 0:
        log_error(
            "APT installation simulation failed."
        )
        return False

    removals = [
        line
        for line in result.stdout.splitlines()
        if line.strip().startswith(("Remv ", "Remv\t"))
    ]

    if removals:
        log_error(
            "APT simulation contains package removals."
        )

        for line in removals:
            log_error("%s", line)

        return False

    log_success(
        "APT simulation completed without package removals."
    )

    return True


# ============================================================
# PACKAGE INSTALLATION
# ============================================================

def install_packages(packages):
    """Install required WireGuard packages."""

    if not packages:
        log_success(
            "No package installation is necessary."
        )
        return True

    command = [
        "apt-get",
        "install",
        "-y",
        "--no-upgrade",
        "--no-remove",
        "--no-install-recommends",
        *packages,
    ]

    logger.info("=" * 64)
    logger.info("WIREGUARD PACKAGE INSTALLATION")
    logger.info("=" * 64)

    log_warning(
        "Installing packages: %s",
        ", ".join(packages),
    )

    log_info(
        "Already installed packages will not be upgraded."
    )

    log_info(
        "APT is instructed not to remove any packages."
    )

    result = execute_command(
        command,
        timeout=900,
    )

    if result is None:
        return False

    if result.stdout.strip():
        for line in result.stdout.splitlines():
            logger.info("[APT] %s", line)

    if result.stderr.strip():
        for line in result.stderr.splitlines():
            logger.warning("[APT] %s", line)

    if result.returncode != 0:
        log_error(
            "WireGuard package installation failed. "
            "APT exit code: %s",
            result.returncode,
        )
        return False

    log_success(
        "APT installation command completed successfully."
    )

    return True


# ============================================================
# POST-INSTALLATION VERIFICATION
# ============================================================

def verify_packages():
    """Verify required packages are installed."""

    all_installed = True

    for package in REQUIRED_PACKAGES:
        if is_package_installed(package):
            log_success(
                "Package installed: %s",
                package,
            )
        else:
            log_error(
                "Package is missing after installation: %s",
                package,
            )
            all_installed = False

    return all_installed


def verify_wireguard_commands():
    """Verify WireGuard utilities are available."""

    all_available = True

    for command in ("wg", "wg-quick"):
        command_path = shutil.which(command)

        if not command_path:
            log_error(
                "WireGuard command is missing: %s",
                command,
            )
            all_available = False
            continue

        log_success(
            "%s available: %s",
            command,
            command_path,
        )

    wg = shutil.which("wg")

    if wg:
        result = execute_command(
            [wg, "--version"],
            timeout=15,
        )

        if result is None or result.returncode != 0:
            log_error("Cannot determine WireGuard version.")
            all_available = False
        else:
            version = (
                result.stdout.strip()
                or result.stderr.strip()
            )

            if version:
                log_info(
                    "WireGuard version: %s",
                    version.splitlines()[0],
                )

    return all_available


def verify_no_interface_created():
    """
    Ensure this package setup module did not create wg0.

    Interface creation belongs to a later module.
    """

    result = execute_command(
        [
            "ip",
            "link",
            "show",
            "dev",
            "wg0",
        ],
        timeout=15,
    )

    if result is None:
        log_error(
            "Cannot verify wg0 interface state."
        )
        return False

    if result.returncode == 0:
        log_warning(
            "wg0 already exists. This module does not manage it."
        )
        return True

    log_success(
        "wg0 has not been created. "
        "Interface creation belongs to a later module."
    )

    return True


def verify_configuration_untouched(original_hash):
    """
    Ensure this module did not create or modify wg0.conf.
    """

    try:
        current_hash = get_file_hash(
            WIREGUARD_CONFIG_FILE
        )
    except OSError:
        return False

    if original_hash is None and current_hash is None:
        log_success("No wg0.conf was created.")
        return True

    if original_hash == current_hash:
        log_success(
            "Existing wg0.conf has not been modified."
        )
        return True

    log_error(
        "wg0.conf state changed during package installation."
    )

    return False


# ============================================================
# MAIN MODULE
# ============================================================

def run(options=None):
    """
    Execute WireGuard package setup.

    Args:
        options:
            argparse.Namespace or dictionary.
            apply=True enables actual installation.
            Default is dry-run.

    Returns:
        bool
    """

    apply_changes = False

    if isinstance(options, dict):
        apply_changes = bool(
            options.get("apply", False)
        )

    elif options is not None:
        apply_changes = bool(
            getattr(options, "apply", False)
        )

    logger.info("=" * 64)
    logger.info("SERVERGUARD - %s", MODULE_NAME)
    logger.info("Version: %s", MODULE_VERSION)
    logger.info("=" * 64)

    if apply_changes:
        log_warning(
            "MODE: APPLY - packages may be installed."
        )
    else:
        log_info(
            "MODE: DRY-RUN - no packages will be installed."
        )

    log_info(
        "Target packages: %s",
        ", ".join(REQUIRED_PACKAGES),
    )

    logger.info("-" * 64)

    # --------------------------------------------------------
    # BASIC CHECKS
    # --------------------------------------------------------

    basic_checks = (
        ("Root privileges", check_root),
        ("Ubuntu operating system", check_ubuntu),
        ("Required commands", check_required_commands),
        ("Protected services", check_protected_services),
        ("PostgreSQL connection", check_postgresql_connection),
        ("SSH configuration", check_ssh_configuration),
    )

    for name, check_function in basic_checks:
        logger.info("CHECK: %s", name)

        try:
            if not check_function():
                log_error(
                    "Pre-installation check failed: %s",
                    name,
                )
                return False

        except Exception:
            logger.exception(
                "Unexpected error during check: %s",
                name,
            )
            return False

    # --------------------------------------------------------
    # CONFIGURATION SNAPSHOT
    # --------------------------------------------------------

    logger.info("-" * 64)
    logger.info("CHECK: Existing WireGuard configuration")

    try:
        original_config_hash = get_file_hash(
            WIREGUARD_CONFIG_FILE
        )
    except OSError:
        return False

    if original_config_hash is None:
        log_info(
            "wg0.conf does not exist before installation."
        )
    else:
        log_warning(
            "Existing wg0.conf detected. "
            "Its contents will be preserved."
        )

    # --------------------------------------------------------
    # PACKAGE STATUS
    # --------------------------------------------------------

    logger.info("-" * 64)
    logger.info("CHECK: Existing WireGuard packages")

    missing_packages = get_installed_packages()

    # --------------------------------------------------------
    # APT SIMULATION
    # --------------------------------------------------------

    logger.info("-" * 64)
    logger.info("CHECK: APT installation simulation")

    if not simulate_installation(missing_packages):
        log_error(
            "Installation plan is not safe. "
            "No package changes have been made by this module."
        )
        return False

    # --------------------------------------------------------
    # DRY-RUN
    # --------------------------------------------------------

    if not apply_changes:
        logger.info("=" * 64)
        logger.info("DRY-RUN COMPLETED")
        logger.info("=" * 64)

        if missing_packages:
            log_info(
                "Packages that would be installed: %s",
                ", ".join(missing_packages),
            )
        else:
            log_success(
                "All required packages are already installed."
            )

        log_info(
            "To perform installation, execute with --apply."
        )

        log_info(
            "No system changes were made."
        )

        return True

    # --------------------------------------------------------
    # ACTUAL INSTALLATION
    # --------------------------------------------------------

    logger.info("-" * 64)
    logger.info("CHECK: Package installation")

    if not install_packages(missing_packages):
        log_error(
            "WireGuard package installation failed."
        )
        return False

    # --------------------------------------------------------
    # VERIFY INSTALLATION
    # --------------------------------------------------------

    logger.info("-" * 64)
    logger.info("CHECK: Installed packages")

    if not verify_packages():
        return False

    logger.info("-" * 64)
    logger.info("CHECK: WireGuard utilities")

    if not verify_wireguard_commands():
        return False

    logger.info("-" * 64)
    logger.info("CHECK: Interface state")

    if not verify_no_interface_created():
        return False

    logger.info("-" * 64)
    logger.info("CHECK: Configuration state")

    if not verify_configuration_untouched(
        original_config_hash
    ):
        return False

    # --------------------------------------------------------
    # PROTECTED SERVICES
    # --------------------------------------------------------

    if not verify_protected_services():
        log_error(
            "WireGuard packages were installed, "
            "but a protected service verification failed."
        )
        return False

    # --------------------------------------------------------
    # SUCCESS
    # --------------------------------------------------------

    logger.info("=" * 64)
    logger.info("WIREGUARD PACKAGE SETUP COMPLETED")
    logger.info("=" * 64)

    log_success(
        "WireGuard packages are installed and verified."
    )

    log_info(
        "Private/public key generation is not performed "
        "by this module."
    )

    log_info(
        "wg0 interface creation is not performed "
        "by this module."
    )

    log_info(
        "VPN autostart is not enabled by this module."
    )

    log_info(
        "Firewall and routing rules were not changed."
    )

    return True


# ============================================================
# STANDALONE EXECUTION
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "ServerGuard WireGuard package setup"
        )
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Install WireGuard packages. "
            "Without this option only a dry-run is performed."
        ),
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s "
            "[%(levelname)s] "
            "%(message)s"
        ),
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    success = run(args)

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
