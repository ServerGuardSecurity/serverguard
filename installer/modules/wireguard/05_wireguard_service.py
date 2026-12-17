
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard - WireGuard Service Setup

Responsibilities:
    - Validate WireGuard configuration.
    - Check UDP port availability.
    - Enable WireGuard systemd autostart.
    - Start wg0 through systemd.
    - Verify interface, VPN address and service state.

Safety:
    - Dry-run by default.
    - Requires --apply to make changes.
    - Does not modify firewall rules.
    - Does not modify SSH, PostgreSQL or Central API.
    - Does not modify the default route.
"""

import argparse
import ipaddress
import logging
import os
import subprocess
import sys
from pathlib import Path


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("ServerGuard.WireGuard.Service")

WG_CONFIG = Path("/etc/wireguard/wg0.conf")

SERVICE = "wg-quick@wg0"
INTERFACE = "wg0"

VPN_ADDRESS = "10.101.0.1"
VPN_NETWORK = "10.101.0.0/24"
VPN_PORT = 51820


class SetupError(Exception):
    pass


def run_command(command, timeout=30):
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise SetupError(
            f"Command timed out: {command[0]}"
        ) from exc
    except OSError as exc:
        raise SetupError(
            f"Cannot execute {command[0]}: {exc}"
        ) from exc


def check_root():
    if os.geteuid() != 0:
        raise SetupError("Root privileges are required.")

    logger.info("[OK] Root privileges confirmed.")


def check_configuration():
    logger.info("=" * 64)
    logger.info("WIREGUARD CONFIGURATION CHECK")
    logger.info("=" * 64)

    if WG_CONFIG.is_symlink() or not WG_CONFIG.is_file():
        raise SetupError(
            "wg0.conf is missing or is a symbolic link."
        )

    config_stat = WG_CONFIG.stat()

    if config_stat.st_uid != 0:
        raise SetupError(
            "wg0.conf must be owned by root."
        )

    if config_stat.st_mode & 0o777 != 0o600:
        raise SetupError(
            "wg0.conf permissions must be 600."
        )

    result = run_command(
        ["wg-quick", "strip", str(WG_CONFIG)]
    )

    if result.returncode != 0:
        raise SetupError(
            "WireGuard configuration validation failed: "
            + result.stderr.strip()
        )

    logger.info("[OK] Configuration syntax is valid.")
    logger.info("[OK] Configuration ownership and permissions are correct.")

    try:
        content = WG_CONFIG.read_text(encoding="ascii")
    except (OSError, UnicodeError) as exc:
        raise SetupError(
            f"Cannot read WireGuard configuration: {exc}"
        ) from exc

    required = (
        "[Interface]",
        f"Address = {VPN_ADDRESS}/24",
        f"ListenPort = {VPN_PORT}",
        "PrivateKey = ",
    )

    for item in required:
        if item not in content:
            raise SetupError(
                f"Required configuration entry is missing: {item}"
            )

    if "[Peer]" in content:
        raise SetupError(
            "Unexpected peer section found. "
            "Peer configuration is handled by a later module."
        )

    logger.info("[OK] VPN address: %s/24", VPN_ADDRESS)
    logger.info("[OK] UDP port: %s", VPN_PORT)
    logger.info("[OK] No client peers are configured yet.")


def check_existing_interface():
    logger.info("=" * 64)
    logger.info("INTERFACE STATE CHECK")
    logger.info("=" * 64)

    result = run_command(
        ["ip", "link", "show", INTERFACE]
    )

    if result.returncode == 0:
        raise SetupError(
            "wg0 already exists. Refusing to start it again."
        )

    # Do not treat every error as an absent interface.
    if "does not exist" not in result.stderr.lower():
        raise SetupError(
            "Unable to determine whether wg0 exists: "
            + result.stderr.strip()
        )

    logger.info("[OK] wg0 is not currently created.")


def check_port():
    logger.info("=" * 64)
    logger.info("UDP PORT CHECK")
    logger.info("=" * 64)

    result = run_command(
        [
            "ss",
            "-H",
            "-lun",
            f"sport = :{VPN_PORT}",
        ]
    )

    if result.returncode != 0:
        raise SetupError(
            "Unable to check UDP port availability."
        )

    if result.stdout.strip():
        raise SetupError(
            f"UDP port {VPN_PORT} is already in use."
        )

    logger.info(
        "[OK] UDP port %s is currently available.",
        VPN_PORT,
    )


def check_route_conflict():
    logger.info("=" * 64)
    logger.info("VPN ROUTE CHECK")
    logger.info("=" * 64)

    result = run_command(["ip", "-4", "route", "show"])

    if result.returncode != 0:
        raise SetupError("Unable to inspect IPv4 routes.")

    vpn_network = ipaddress.ip_network(VPN_NETWORK)

    for line in result.stdout.splitlines():
        parts = line.split()

        if not parts:
            continue

        try:
            existing_network = ipaddress.ip_network(
                parts[0],
                strict=False,
            )
        except ValueError:
            continue

        if vpn_network.overlaps(existing_network):
            raise SetupError(
                "VPN network overlaps an existing route: "
                + line
            )

    logger.info(
        "[OK] VPN network %s does not overlap existing routes.",
        VPN_NETWORK,
    )


def check_protected_services():
    logger.info("=" * 64)
    logger.info("PROTECTED SERVICES CHECK")
    logger.info("=" * 64)

    # Central API is intentionally not required here.
    # It will be deployed in a later installation stage.

    for service in (
        "postgresql",
        "ssh",
    ):
        result = run_command(
            ["systemctl", "is-active", service]
        )

        if (
            result.returncode != 0
            or result.stdout.strip() != "active"
        ):
            raise SetupError(
                f"Protected service is not active: {service}"
            )

        logger.info("[OK] %s is active.", service)

    result = run_command(["pg_isready"])

    if result.returncode != 0:
        raise SetupError(
            "PostgreSQL is not accepting connections."
        )

    result = run_command(["sshd", "-t"])

    if result.returncode != 0:
        raise SetupError(
            "SSH configuration validation failed."
        )

    logger.info("[OK] PostgreSQL accepts connections.")
    logger.info("[OK] SSH configuration is valid.")


def verify_service():
    logger.info("=" * 64)
    logger.info("WIREGUARD SERVICE VERIFICATION")
    logger.info("=" * 64)

    result = run_command(
        ["systemctl", "is-active", SERVICE]
    )

    if result.returncode != 0 or result.stdout.strip() != "active":
        raise SetupError(
            "WireGuard systemd service is not active."
        )

    logger.info("[OK] %s is active.", SERVICE)

    result = run_command(
        ["systemctl", "is-enabled", SERVICE]
    )

    if result.returncode != 0 or result.stdout.strip() != "enabled":
        raise SetupError(
            "WireGuard autostart is not enabled."
        )

    logger.info("[OK] WireGuard autostart is enabled.")

    result = run_command(
        ["ip", "-4", "address", "show", "dev", INTERFACE]
    )

    if result.returncode != 0:
        raise SetupError(
            "Cannot inspect wg0 IPv4 address."
        )

    if f"inet {VPN_ADDRESS}/24" not in result.stdout:
        raise SetupError(
            "Expected VPN address is not configured."
        )

    logger.info(
        "[OK] VPN address %s/24 is assigned to wg0.",
        VPN_ADDRESS,
    )

    result = run_command(
        ["wg", "show", INTERFACE, "listen-port"]
    )

    if (
        result.returncode != 0
        or result.stdout.strip() != str(VPN_PORT)
    ):
        raise SetupError(
            "WireGuard is not listening on the expected UDP port."
        )

    logger.info("[OK] WireGuard listens on UDP %s.", VPN_PORT)

    result = run_command(
        ["wg", "show", INTERFACE]
    )

    if result.returncode != 0:
        raise SetupError("wg show verification failed.")

    logger.info("[OK] WireGuard interface is operational.")


def verify_protected_services_after():
    logger.info("=" * 64)
    logger.info("POST-START PROTECTED SERVICES CHECK")
    logger.info("=" * 64)

    check_protected_services()

    logger.info(
        "[OK] PostgreSQL and SSH remain operational."
    )


def enable_autostart():
    logger.info("=" * 64)
    logger.info("ENABLING WIREGUARD AUTOSTART")
    logger.info("=" * 64)

    result = run_command(
        [
            "systemctl",
            "enable",
            SERVICE,
        ],
        timeout=30,
    )

    if result.returncode != 0:
        raise SetupError(
            "Failed to enable WireGuard autostart: "
            + result.stderr.strip()
        )

    logger.info("[OK] WireGuard autostart enabled.")


def start_service():
    logger.info("=" * 64)
    logger.info("STARTING WIREGUARD")
    logger.info("=" * 64)

    result = run_command(
        [
            "systemctl",
            "start",
            SERVICE,
        ],
        timeout=60,
    )

    if result.returncode != 0:
        status = run_command(
            ["systemctl", "status", SERVICE, "--no-pager"],
            timeout=15,
        )

        raise SetupError(
            "Failed to start WireGuard: "
            + result.stderr.strip()
            + "\n"
            + status.stdout.strip()
        )

    logger.info("[OK] WireGuard service start command completed.")


def main():
    parser = argparse.ArgumentParser(
        description="Start WireGuard and enable autostart."
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Start wg0 and enable systemd autostart.",
    )

    args = parser.parse_args()

    logger.info("=" * 64)
    logger.info("SERVERGUARD - WIREGUARD SERVICE")
    logger.info("=" * 64)

    try:
        check_root()
        check_configuration()
        check_existing_interface()
        check_port()
        check_route_conflict()
        check_protected_services()

        if not args.apply:
            logger.info("=" * 64)
            logger.info("DRY-RUN COMPLETED SUCCESSFULLY")
            logger.info("=" * 64)
            logger.info("[INFO] No system changes were made.")
            logger.info("[INFO] Planned service: %s", SERVICE)
            logger.info("[INFO] Planned actions:")
            logger.info("[INFO] 1. Enable systemd autostart.")
            logger.info("[INFO] 2. Start WireGuard.")
            logger.info("[INFO] 3. Assign VPN address to wg0.")
            logger.info("[INFO] 4. Verify service and interface.")
            logger.info("[INFO] Run with --apply to continue.")
            return 0

        enable_autostart()
        start_service()

        verify_service()
        verify_protected_services_after()

        logger.info("=" * 64)
        logger.info("WIREGUARD SERVICE SETUP COMPLETED")
        logger.info("=" * 64)
        logger.info("[OK] wg0 is active.")
        logger.info("[OK] VPN address %s/24 is assigned.", VPN_ADDRESS)
        logger.info("[OK] UDP port %s is configured.", VPN_PORT)
        logger.info("[OK] Autostart is enabled.")

        logger.info(
            "[WARNING] UFW has not been modified. "
            "External VPN connections may be blocked."
        )

        return 0

    except SetupError as exc:
        logger.error("[ERROR] %s", exc)
        return 1

    except Exception:
        logger.exception(
            "Unexpected error during WireGuard service setup."
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
