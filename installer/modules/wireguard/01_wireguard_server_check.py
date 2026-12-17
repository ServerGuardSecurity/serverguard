
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Installer
WireGuard Module 01: Server Environment Check

Version: 1.0.1

Purpose:
    Read-only diagnostics before WireGuard installation.

Checks:
    - Root privileges.
    - Ubuntu operating system and version.
    - Python version.
    - Required system commands.
    - Default network route.
    - Network interfaces.
    - WireGuard packages and utilities.
    - Existing WireGuard configuration.
    - wg0 interface.
    - WireGuard systemd service.
    - UDP port 51820.

Safety:
    This module does not modify the system.
    It does not install or remove packages.
    It does not create keys or configuration files.
    It does not change network interfaces, routes or firewall rules.

Interface:
    run(options=None) -> bool
"""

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

MODULE_NAME = "WireGuard Server Check"
MODULE_VERSION = "1.0.1"

WIREGUARD_INTERFACE = "wg0"
WIREGUARD_ADDRESS = "10.101.0.1"
WIREGUARD_PORT = 51820

WIREGUARD_CONFIG_DIR = Path("/etc/wireguard")
WIREGUARD_CONFIG_FILE = WIREGUARD_CONFIG_DIR / "wg0.conf"

WIREGUARD_SERVICE = "wg-quick@wg0"

MIN_PYTHON_VERSION = (3, 10)

REQUIRED_COMMANDS = (
    "ip",
    "ss",
    "systemctl",
    "apt-get",
    "dpkg-query",
)

OPTIONAL_COMMANDS = (
    "wg",
    "wg-quick",
)

logger = logging.getLogger(
    "serverguard.installer.wireguard.server_check"
)


# ============================================================
# STATISTICS
# ============================================================

STATISTICS = {
    "passed": 0,
    "warnings": 0,
    "failed": 0,
}


def reset_statistics():
    for key in STATISTICS:
        STATISTICS[key] = 0


# ============================================================
# LOGGING HELPERS
# ============================================================

def log_success(message, *args):
    STATISTICS["passed"] += 1
    logger.info("[OK] " + message, *args)


def log_warning(message, *args):
    STATISTICS["warnings"] += 1
    logger.warning("[WARNING] " + message, *args)


def log_error(message, *args):
    STATISTICS["failed"] += 1
    logger.error("[ERROR] " + message, *args)


def log_info(message, *args):
    logger.info("[INFO] " + message, *args)


# ============================================================
# COMMAND EXECUTION
# ============================================================

def execute_command(command, timeout=15):
    """
    Execute a command without using a shell.

    Returns:
        CompletedProcess or None.
    """

    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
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
# ROOT CHECK
# ============================================================

def check_root():
    if os.geteuid() != 0:
        log_error(
            "Installer must be executed with root privileges."
        )
        return False

    log_success("Root privileges confirmed.")
    return True


# ============================================================
# OPERATING SYSTEM CHECK
# ============================================================

def read_os_release():
    """Read /etc/os-release."""

    release_file = Path("/etc/os-release")

    if not release_file.is_file():
        log_error("/etc/os-release was not found.")
        return {}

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
            "Cannot read /etc/os-release: %s",
            error,
        )

    return information


def check_operating_system():
    information = read_os_release()

    if not information:
        return False

    distribution = information.get(
        "ID",
        "",
    ).lower()

    version = information.get(
        "VERSION_ID",
        "unknown",
    )

    description = information.get(
        "PRETTY_NAME",
        platform.platform(),
    )

    log_info("Operating system: %s", description)

    if distribution != "ubuntu":
        log_error(
            "Unsupported operating system. Ubuntu is required."
        )
        return False

    log_success(
        "Ubuntu detected. Version: %s",
        version,
    )

    return True


# ============================================================
# PYTHON CHECK
# ============================================================

def check_python_version():
    current_version = sys.version_info[:2]

    log_info(
        "Python version: %s.%s",
        current_version[0],
        current_version[1],
    )

    if current_version < MIN_PYTHON_VERSION:
        log_error(
            "Python %s.%s or newer is required.",
            MIN_PYTHON_VERSION[0],
            MIN_PYTHON_VERSION[1],
        )
        return False

    log_success("Python version is supported.")
    return True


# ============================================================
# SYSTEM COMMAND CHECK
# ============================================================

def check_required_commands():
    missing_commands = []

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
            missing_commands.append(command)

    if missing_commands:
        log_error(
            "Missing required commands: %s",
            ", ".join(missing_commands),
        )
        return False

    return True


def check_optional_commands():
    for command in OPTIONAL_COMMANDS:

        command_path = shutil.which(command)

        if command_path:
            log_info(
                "%s is installed: %s",
                command,
                command_path,
            )
        else:
            log_info(
                "%s is not installed. "
                "This is acceptable before WireGuard setup.",
                command,
            )

    return True


# ============================================================
# NETWORK CHECK
# ============================================================

def check_default_route():
    result = execute_command(
        ["ip", "route", "show", "default"]
    )

    if result is None:
        return False

    if result.returncode != 0:
        log_error(
            "Cannot read routing table: %s",
            result.stderr.strip(),
        )
        return False

    routes = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]

    if not routes:
        log_error("Default network route was not found.")
        return False

    for route in routes:
        log_info("Default route: %s", route)

    log_success("Default network route is available.")
    return True


def check_network_interfaces():
    result = execute_command(
        ["ip", "-brief", "addr", "show"]
    )

    if result is None:
        return False

    if result.returncode != 0:
        log_error(
            "Cannot inspect network interfaces: %s",
            result.stderr.strip(),
        )
        return False

    interfaces = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]

    if not interfaces:
        log_error("No network interfaces were found.")
        return False

    log_info("Detected network interfaces:")

    for interface in interfaces:
        log_info("  %s", interface)

    log_success(
        "Network interfaces detected: %d",
        len(interfaces),
    )

    return True


# ============================================================
# WIREGUARD PACKAGE CHECK
# ============================================================

def check_wireguard_packages():
    packages = (
        "wireguard",
        "wireguard-tools",
    )

    installed = []
    missing = []

    for package in packages:

        result = execute_command(
            [
                "dpkg-query",
                "-W",
                "-f=${db:Status-Status}",
                package,
            ]
        )

        if (
            result is not None
            and result.returncode == 0
            and result.stdout.strip() == "installed"
        ):
            installed.append(package)
            log_info("Package %s is installed.", package)
        else:
            missing.append(package)
            log_info("Package %s is not installed.", package)

    if installed and missing:
        log_warning(
            "Partial WireGuard package installation detected. "
            "Installed: %s. Missing: %s.",
            ", ".join(installed),
            ", ".join(missing),
        )

    elif not installed:
        log_success(
            "WireGuard is not installed. "
            "This is acceptable before installation."
        )

    else:
        log_success("WireGuard packages are installed.")

    return True


# ============================================================
# WIREGUARD CONFIGURATION CHECK
# ============================================================

def check_wireguard_configuration():
    if WIREGUARD_CONFIG_DIR.exists():

        if not WIREGUARD_CONFIG_DIR.is_dir():
            log_error(
                "%s exists but is not a directory.",
                WIREGUARD_CONFIG_DIR,
            )
            return False

        log_info(
            "Configuration directory exists: %s",
            WIREGUARD_CONFIG_DIR,
        )

    else:
        log_info(
            "WireGuard configuration directory does not exist."
        )

    if not WIREGUARD_CONFIG_FILE.exists():
        log_success(
            "wg0.conf does not exist. "
            "No existing interface configuration will be overwritten."
        )
        return True

    if not WIREGUARD_CONFIG_FILE.is_file():
        log_error(
            "wg0.conf exists but is not a regular file."
        )
        return False

    log_warning(
        "Existing wg0.conf detected. "
        "The next setup module must preserve and inspect it."
    )

    try:
        permissions = (
            WIREGUARD_CONFIG_FILE.stat().st_mode & 0o777
        )

        log_info(
            "wg0.conf permissions: %04o",
            permissions,
        )

        if permissions != 0o600:
            log_warning(
                "wg0.conf permissions are not 0600."
            )

        else:
            log_success(
                "wg0.conf permissions are 0600."
            )

    except OSError as error:
        log_error(
            "Cannot inspect configuration permissions: %s",
            error,
        )
        return False

    return True


# ============================================================
# WIREGUARD INTERFACE CHECK
# ============================================================

def check_wireguard_interface():
    result = execute_command(
        [
            "ip",
            "link",
            "show",
            "dev",
            WIREGUARD_INTERFACE,
        ]
    )

    if result is None:
        return False

    if result.returncode == 0:

        log_warning(
            "Interface %s already exists. "
            "Inspect it before creating or modifying it.",
            WIREGUARD_INTERFACE,
        )

        address_result = execute_command(
            [
                "ip",
                "-brief",
                "addr",
                "show",
                "dev",
                WIREGUARD_INTERFACE,
            ]
        )

        if (
            address_result is None
            or address_result.returncode != 0
        ):
            log_warning(
                "Could not retrieve interface address details."
            )
        else:
            log_info(
                "Interface details: %s",
                address_result.stdout.strip(),
            )

        return True

    if "does not exist" in result.stderr.lower():
        log_success(
            "Interface %s does not exist. "
            "This is expected before setup.",
            WIREGUARD_INTERFACE,
        )
        return True

    log_error(
        "Cannot inspect interface %s: %s",
        WIREGUARD_INTERFACE,
        result.stderr.strip(),
    )
    return False


# ============================================================
# WIREGUARD SERVICE CHECK
# ============================================================

def check_wireguard_service():
    active_result = execute_command(
        [
            "systemctl",
            "is-active",
            WIREGUARD_SERVICE,
        ]
    )

    enabled_result = execute_command(
        [
            "systemctl",
            "is-enabled",
            WIREGUARD_SERVICE,
        ]
    )

    if active_result is None or enabled_result is None:
        return False

    active_state = active_result.stdout.strip()
    enabled_state = enabled_result.stdout.strip()

    if active_result.returncode == 0:
        log_warning(
            "WireGuard service is already active: %s",
            active_state,
        )
    else:
        log_success(
            "WireGuard service is not active before setup."
        )

    if enabled_result.returncode == 0:
        log_info(
            "WireGuard service autostart: %s",
            enabled_state,
        )
    else:
        log_info(
            "WireGuard service is not enabled for autostart."
        )

    return True


# ============================================================
# UDP PORT CHECK
# ============================================================

def check_wireguard_port():
    result = execute_command(
        [
            "ss",
            "-H",
            "-lun",
        ]
    )

    if result is None:
        return False

    if result.returncode != 0:
        log_error(
            "Cannot inspect UDP sockets: %s",
            result.stderr.strip(),
        )
        return False

    matching_lines = []

    for line in result.stdout.splitlines():

        fields = line.split()

        if len(fields) < 5:
            continue

        local_address = fields[4]

        # Supports:
        # 0.0.0.0:51820
        # *:51820
        # [::]:51820
        # [::ffff:0.0.0.0]:51820

        if local_address.endswith(
            ":" + str(WIREGUARD_PORT)
        ):
            matching_lines.append(line.strip())

    if not matching_lines:
        log_success(
            "UDP port %s is currently free.",
            WIREGUARD_PORT,
        )
        return True

    service_result = execute_command(
        [
            "systemctl",
            "is-active",
            WIREGUARD_SERVICE,
        ]
    )

    wireguard_active = (
        service_result is not None
        and service_result.returncode == 0
    )

    for line in matching_lines:
        log_info(
            "UDP port %s listener: %s",
            WIREGUARD_PORT,
            line,
        )

    if wireguard_active:
        log_warning(
            "UDP port %s is already used by an active "
            "WireGuard service.",
            WIREGUARD_PORT,
        )
        return True

    log_error(
        "UDP port %s is occupied while WireGuard is not active.",
        WIREGUARD_PORT,
    )

    return False


# ============================================================
# MAIN MODULE
# ============================================================

def run(options=None):
    """
    Execute read-only WireGuard server diagnostics.

    Args:
        options: Optional installer options.

    Returns:
        bool: True if all blocking checks passed.
    """

    reset_statistics()

    logger.info("=" * 64)
    logger.info("SERVERGUARD - %s", MODULE_NAME)
    logger.info("Version: %s", MODULE_VERSION)
    logger.info("=" * 64)

    log_info("Diagnostic mode: READ-ONLY")
    log_info("Target interface: %s", WIREGUARD_INTERFACE)
    log_info("Target VPN address: %s", WIREGUARD_ADDRESS)
    log_info("Target UDP port: %s", WIREGUARD_PORT)

    checks = (
        ("Root privileges", check_root),
        ("Operating system", check_operating_system),
        ("Python version", check_python_version),
        ("Required system commands", check_required_commands),
        ("Default network route", check_default_route),
        ("Network interfaces", check_network_interfaces),
        ("WireGuard commands", check_optional_commands),
        ("WireGuard packages", check_wireguard_packages),
        ("WireGuard configuration", check_wireguard_configuration),
        ("WireGuard interface", check_wireguard_interface),
        ("WireGuard systemd service", check_wireguard_service),
        ("WireGuard UDP port", check_wireguard_port),
    )

    failed_checks = []

    for check_name, check_function in checks:

        logger.info("-" * 64)
        logger.info("CHECK: %s", check_name)

        try:
            result = check_function()

        except Exception:
            logger.exception(
                "Unexpected error during check: %s",
                check_name,
            )
            result = False

        if not result:
            failed_checks.append(check_name)

    logger.info("=" * 64)
    logger.info("WIREGUARD SERVER CHECK SUMMARY")
    logger.info("=" * 64)

    logger.info(
        "Passed: %d",
        STATISTICS["passed"],
    )

    logger.info(
        "Warnings: %d",
        STATISTICS["warnings"],
    )

    logger.info(
        "Failed: %d",
        STATISTICS["failed"],
    )

    if failed_checks:

        log_error("Server environment check FAILED.")

        for check_name in failed_checks:
            logger.error(
                "Blocking check failed: %s",
                check_name,
            )

        log_error(
            "Resolve blocking issues before continuing."
        )

        logger.info("=" * 64)
        return False

    log_success(
        "Server environment check completed successfully."
    )

    log_info(
        "Server is ready for the next WireGuard setup stage."
    )

    logger.info("=" * 64)

    return True


# ============================================================
# STANDALONE EXECUTION
# ============================================================

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    success = run()

    sys.exit(0 if success else 1)
