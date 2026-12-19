
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - Time Setup Module

Version: 1.2.1

Modes:
    Default:
        Configure UTC timezone and NTP synchronization.

    --verify:
        Perform read-only verification of timezone,
        NTP configuration, clock synchronization
        and time synchronization service.

Safety:
    - Never manually changes the system clock.
    - Does not modify unrelated services.
    - Installs systemd-timesyncd only if the server has no NTP service.
    - --verify performs no system modifications.
"""

import argparse
import logging
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional, Any


APP_NAME = "ServerGuard Central"
VERSION = "1.2.1"

EXPECTED_TIMEZONE = "Etc/UTC"
NTP_SERVICE = "systemd-timesyncd.service"

COMMAND_TIMEOUT = 30

# The first synchronization takes a moment after NTP has been switched on.
SYNC_WAIT_SECONDS = 120
SYNC_POLL_SECONDS = 5

# Some providers block NTP (UDP 123). The clock is then compared with the
# time these sites report over HTTPS.
TIME_REFERENCE_URLS = (
    "https://www.cloudflare.com",
    "https://www.google.com",
    "https://api.ipify.org",
)
MAX_CLOCK_OFFSET_SECONDS = 10

logger = logging.getLogger("serverguard.time_setup")


# ============================================================
# LOGGING
# ============================================================

def setup_logger() -> None:
    if logger.handlers:
        return

    logger.setLevel(logging.INFO)

    handler = logging.StreamHandler(sys.stdout)

    handler.setFormatter(
        logging.Formatter(
            "[TIME SETUP] %(asctime)s | %(levelname)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
    )

    logger.addHandler(handler)


# ============================================================
# COMMAND EXECUTION
# ============================================================

def run_command(
    command: list,
    timeout: int = COMMAND_TIMEOUT
) -> subprocess.CompletedProcess:

    logger.debug("Executing: %s", " ".join(command))

    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False
    )


def command_exists(command: str) -> bool:
    return shutil.which(command) is not None


def execute_command(command: list, description: str) -> bool:
    logger.info("%s...", description)

    try:
        result = run_command(command)

    except subprocess.TimeoutExpired:
        logger.error("Command timed out: %s", description)
        return False

    except OSError as error:
        logger.error("Cannot execute command: %s", error)
        return False

    if result.returncode != 0:
        error_message = (
            result.stderr.strip()
            or result.stdout.strip()
        )

        logger.error(
            "%s failed: %s",
            description,
            error_message or "Unknown error"
        )

        return False

    logger.info("%s completed successfully.", description)
    return True


# ============================================================
# SYSTEM CHECKS
# ============================================================

def is_root() -> bool:
    return os.geteuid() == 0


def check_system() -> bool:
    required_commands = [
        "timedatectl",
        "systemctl"
    ]

    for command in required_commands:
        if not command_exists(command):
            logger.error(
                "Required command is not available: %s",
                command
            )
            return False

    return True


def is_container() -> bool:
    """In a container the clock belongs to the host and cannot be set here."""

    if not command_exists("systemd-detect-virt"):
        return False

    try:
        return run_command(
            ["systemd-detect-virt", "--container", "--quiet"]
        ).returncode == 0

    except (OSError, subprocess.TimeoutExpired):
        return False


def get_clock_offset() -> Optional[float]:
    """Seconds between this clock and the time of a public HTTPS site."""

    for url in TIME_REFERENCE_URLS:
        request = urllib.request.Request(url, method="HEAD")

        try:
            try:
                with urllib.request.urlopen(request, timeout=8) as response:
                    header = response.headers.get("Date")

            except urllib.error.HTTPError as error:
                header = error.headers.get("Date")

            if header:
                return (
                    datetime.now(timezone.utc)
                    - parsedate_to_datetime(header)
                ).total_seconds()

        except (OSError, ValueError, TypeError) as error:
            logger.debug("Cannot read the time of %s: %s", url, error)

    return None


def get_timedatectl_properties() -> dict:
    result = run_command([
        "timedatectl",
        "show",
        "--all"
    ])

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or "timedatectl failed"
        )

    properties = {}

    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value

    return properties


# ============================================================
# TIMEZONE CONFIGURATION
# ============================================================

def configure_timezone() -> bool:
    logger.info("Configuring system timezone...")

    try:
        properties = get_timedatectl_properties()

        current_timezone = properties.get(
            "Timezone",
            ""
        )

        logger.info(
            "Current timezone: %s",
            current_timezone
        )

        if current_timezone == EXPECTED_TIMEZONE:
            logger.info(
                "Timezone is already configured correctly."
            )
            return True

    except Exception as error:
        logger.error(
            "Cannot read current timezone: %s",
            error
        )
        return False

    return execute_command(
        [
            "timedatectl",
            "set-timezone",
            EXPECTED_TIMEZONE
        ],
        "Setting timezone to UTC"
    )


# ============================================================
# NTP CONFIGURATION
# ============================================================

def configure_ntp() -> bool:
    logger.info("Enabling NTP synchronization...")

    if is_container():
        logger.info(
            "The server is a container: its clock is set by the host."
        )
        return True

    try:
        can_ntp = get_timedatectl_properties().get("CanNTP", "yes")

    except Exception as error:
        logger.error("Cannot read the NTP state: %s", error)
        return False

    # Minimal images come without any NTP service.
    if can_ntp.lower() == "no" and not install_timesyncd():
        return False

    return execute_command(
        [
            "timedatectl",
            "set-ntp",
            "true"
        ],
        "Enabling NTP"
    )


# ============================================================
# SYSTEMD TIMESYNCD
# ============================================================

def install_timesyncd() -> bool:
    logger.info("The server has no NTP service. Installing systemd-timesyncd...")

    environment = os.environ.copy()
    environment["DEBIAN_FRONTEND"] = "noninteractive"

    try:
        result = subprocess.run(
            [
                "apt-get",
                "-o", "DPkg::Lock::Timeout=600",
                "install", "-y",
                "systemd-timesyncd",
            ],
            capture_output=True,
            text=True,
            timeout=1200,
            env=environment,
            check=False
        )

    except (OSError, subprocess.TimeoutExpired) as error:
        logger.error("Cannot install systemd-timesyncd: %s", error)
        return False

    if result.returncode != 0:
        logger.error(
            "Cannot install systemd-timesyncd: %s",
            (result.stderr or result.stdout).strip()[-2000:]
        )
        return False

    return True

def is_timesyncd_installed() -> Optional[bool]:
    try:
        result = run_command([
            "systemctl",
            "list-unit-files",
            NTP_SERVICE,
            "--no-legend"
        ])

    except (OSError, subprocess.TimeoutExpired) as error:
        logger.error(
            "Cannot check systemd-timesyncd: %s",
            error
        )
        return None

    # Newer systemd versions also return an error code, without any message,
    # when the unit simply does not exist (the server uses chrony).
    if result.returncode != 0 and result.stderr.strip():
        logger.error(
            "Cannot check systemd-timesyncd: %s",
            result.stderr.strip()
        )
        return None

    return bool(result.stdout.strip())


def configure_timesyncd() -> bool:
    logger.info("Checking systemd-timesyncd...")

    if is_container():
        return True

    installed = is_timesyncd_installed()

    if installed is None:
        return False

    if not installed:
        logger.warning(
            "systemd-timesyncd is not installed. "
            "NTP synchronization will be checked independently."
        )
        return True

    return execute_command(
        [
            "systemctl",
            "enable",
            "--now",
            NTP_SERVICE
        ],
        "Enabling and starting systemd-timesyncd"
    )


# ============================================================
# VERIFICATION
# ============================================================

def check_timezone(properties: dict) -> bool:
    timezone = properties.get("Timezone", "")

    logger.info(
        "Current timezone: %s",
        timezone
    )

    if timezone != EXPECTED_TIMEZONE:
        logger.error(
            "Incorrect timezone. Expected: %s",
            EXPECTED_TIMEZONE
        )
        return False

    logger.info("Timezone verification passed.")
    return True


def check_ntp_enabled(properties: dict) -> bool:
    if is_container():
        logger.info("NTP is managed by the host of this container.")
        return True

    ntp_enabled = properties.get("NTP", "no")

    logger.info(
        "NTP enabled: %s",
        ntp_enabled
    )

    if ntp_enabled.lower() != "yes":
        logger.error("NTP is not enabled.")
        return False

    logger.info("NTP configuration verification passed.")
    return True


def check_clock_synchronization(properties: dict) -> bool:
    deadline = time.monotonic() + SYNC_WAIT_SECONDS
    waiting = False

    while (
        properties.get("NTPSynchronized", "no").lower() != "yes"
        and not is_container()
        and time.monotonic() < deadline
    ):
        if not waiting:
            logger.info(
                "Waiting for the first clock synchronization "
                "(up to %d seconds)...",
                SYNC_WAIT_SECONDS
            )
            waiting = True

        time.sleep(SYNC_POLL_SECONDS)

        try:
            properties = get_timedatectl_properties()

        except Exception as error:
            logger.warning("Cannot read the clock state: %s", error)

    synchronized = properties.get(
        "NTPSynchronized",
        "no"
    )

    logger.info(
        "System clock synchronized: %s",
        synchronized
    )

    if synchronized.lower() != "yes":
        offset = get_clock_offset()

        if offset is not None and abs(offset) <= MAX_CLOCK_OFFSET_SECONDS:
            logger.warning(
                "NTP has not confirmed the synchronization, but the clock "
                "is correct (checked over HTTPS, difference %.0f s). "
                "The provider may be blocking NTP (UDP port 123).",
                abs(offset)
            )
            return True

        logger.error(
            "System clock is not synchronized and %s.",
            "could not be checked over HTTPS" if offset is None
            else "is wrong by {:.0f} seconds".format(abs(offset))
        )
        return False

    logger.info(
        "Clock synchronization verification passed."
    )
    return True


def check_timesyncd_status() -> bool:
    if is_container():
        return True

    installed = is_timesyncd_installed()

    if installed is None:
        return False

    if not installed:
        logger.warning(
            "systemd-timesyncd is not installed. "
            "Checking overall NTP synchronization instead."
        )
        return True

    try:
        result = run_command([
            "systemctl",
            "is-active",
            NTP_SERVICE
        ])

    except (OSError, subprocess.TimeoutExpired) as error:
        logger.error(
            "Cannot check systemd-timesyncd status: %s",
            error
        )
        return False

    status = result.stdout.strip()

    logger.info(
        "systemd-timesyncd status: %s",
        status or "unknown"
    )

    if result.returncode == 0 and status == "active":
        logger.info(
            "systemd-timesyncd verification passed."
        )
        return True

    logger.error(
        "systemd-timesyncd is installed but not active."
    )
    return False


def verify_configuration() -> bool:
    logger.info("Verifying time configuration...")

    try:
        properties = get_timedatectl_properties()

    except Exception as error:
        logger.error(
            "Cannot verify time configuration: %s",
            error
        )
        return False

    checks = [
        ("Timezone", check_timezone(properties)),
        ("NTP", check_ntp_enabled(properties)),
        (
            "Clock synchronization",
            check_clock_synchronization(properties)
        ),
        (
            "systemd-timesyncd",
            check_timesyncd_status()
        )
    ]

    passed = sum(
        1 for _, result in checks if result
    )

    failed = len(checks) - passed

    logger.info("=" * 60)
    logger.info("TIME CONFIGURATION VERIFICATION SUMMARY")
    logger.info("=" * 60)

    for name, result in checks:
        logger.info(
            "%s: %s",
            name,
            "PASS" if result else "FAIL"
        )

    logger.info("Passed: %d/%d", passed, len(checks))
    logger.info("Failed: %d/%d", failed, len(checks))

    if failed == 0:
        logger.info(
            "TIME CONFIGURATION VERIFICATION PASSED."
        )
        logger.info(
            "No system settings were modified."
        )
        return True

    logger.error(
        "TIME CONFIGURATION VERIFICATION FAILED."
    )
    return False


# ============================================================
# MAIN SETUP
# ============================================================

def run(options: Optional[Any] = None) -> bool:
    setup_logger()

    logger.info("=" * 60)
    logger.info("%s - TIME CONFIGURATION", APP_NAME)
    logger.info("Version: %s", VERSION)
    logger.info("=" * 60)

    if not is_root():
        logger.error(
            "This module must be executed as root."
        )
        return False

    if not check_system():
        return False

    # Step 1: Configure UTC timezone.
    if not configure_timezone():
        return False

    # Step 2: Enable NTP.
    if not configure_ntp():
        return False

    # Step 3: Configure systemd-timesyncd if available.
    if not configure_timesyncd():
        return False

    # Step 4: Verify final configuration.
    if not verify_configuration():
        logger.error(
            "Time configuration verification failed."
        )
        return False

    logger.info("=" * 60)
    logger.info(
        "TIME CONFIGURATION COMPLETED SUCCESSFULLY"
    )
    logger.info("Timezone: %s", EXPECTED_TIMEZONE)
    logger.info("NTP: enabled")
    logger.info("Clock synchronization: verified")
    logger.info("=" * 60)

    return True


# ============================================================
# READ-ONLY VERIFICATION MODE
# ============================================================

def run_verify() -> bool:
    setup_logger()

    logger.info("=" * 60)
    logger.info(
        "%s - TIME CONFIGURATION VERIFICATION",
        APP_NAME
    )
    logger.info("Version: %s", VERSION)
    logger.info("MODE: READ-ONLY")
    logger.info("=" * 60)

    logger.info(
        "No system settings will be modified."
    )

    if not is_root():
        logger.error(
            "This module must be executed as root."
        )
        return False

    if not check_system():
        return False

    result = verify_configuration()

    logger.info("=" * 60)

    if result:
        logger.info(
            "TIME CONFIGURATION VERIFICATION COMPLETED SUCCESSFULLY."
        )
    else:
        logger.error(
            "TIME CONFIGURATION VERIFICATION FAILED."
        )

    logger.info("=" * 60)

    return result


# ============================================================
# ENTRY POINT
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "ServerGuard Central time configuration "
            "and verification"
        )
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Perform read-only verification "
            "without modifying system settings"
        )
    )

    args = parser.parse_args()

    if args.verify:
        return 0 if run_verify() else 1

    return 0 if run() else 1


if __name__ == "__main__":
    sys.exit(main())
