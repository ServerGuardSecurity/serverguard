
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard - WireGuard Interface Configuration

Responsibilities:
    - Verify server key pair.
    - Prepare /etc/wireguard/wg0.conf.
    - Configure VPN address and UDP listening port.
    - Validate configuration using wg-quick.

Safety:
    - Dry-run by default.
    - Requires --apply to create configuration.
    - Never overwrites an existing configuration.
    - Does not start wg0.
    - Does not enable systemd autostart.
    - Does not modify firewall or routing.
    - Does not require ServerGuard Central API.
"""

import argparse
import logging
import os
import re
import subprocess
import sys
from pathlib import Path


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("ServerGuard.WireGuard.Interface")

WG = Path("/usr/bin/wg")
WG_QUICK = Path("/usr/bin/wg-quick")
IP = Path("/usr/sbin/ip")

WIREGUARD_DIR = Path("/etc/wireguard")
PRIVATE_KEY_FILE = WIREGUARD_DIR / "server_private.key"
PUBLIC_KEY_FILE = WIREGUARD_DIR / "server_public.key"
CONFIG_FILE = WIREGUARD_DIR / "wg0.conf"

VPN_ADDRESS = "10.101.0.1/24"
LISTEN_PORT = 51820

PROTECTED_SERVICES = (
    "postgresql",
    "ssh",
)

KEY_PATTERN = r"[A-Za-z0-9+/]{43}="


class SetupError(Exception):
    pass


def run_command(command, input_data=None):
    try:
        return subprocess.run(
            command,
            input=input_data,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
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


def check_environment():
    logger.info("=" * 64)
    logger.info("ENVIRONMENT CHECK")
    logger.info("=" * 64)

    check_root()

    for command in (WG, WG_QUICK, IP):
        if not command.is_file():
            raise SetupError(
                f"Required command not found: {command}"
            )

    result = run_command([str(WG), "--version"])

    if result.returncode != 0:
        raise SetupError("WireGuard utility check failed.")

    logger.info("[OK] WireGuard utility available.")
    logger.info("[INFO] %s", result.stdout.strip())
    logger.info("[OK] wg-quick utility available.")
    logger.info("[OK] ip utility available.")

    if WIREGUARD_DIR.is_symlink():
        raise SetupError(
            "WireGuard directory must not be a symbolic link."
        )

    if not WIREGUARD_DIR.is_dir():
        raise SetupError(
            "WireGuard directory does not exist."
        )

    directory_stat = WIREGUARD_DIR.stat()

    if directory_stat.st_uid != 0:
        raise SetupError(
            "WireGuard directory must be owned by root."
        )

    if directory_stat.st_mode & 0o777 != 0o700:
        raise SetupError(
            "WireGuard directory permissions must be 700."
        )

    logger.info(
        "[OK] WireGuard directory ownership and permissions are correct."
    )

    return True


def check_key_file(path, expected_mode):
    if path.is_symlink() or not path.is_file():
        raise SetupError(
            f"Required key file is missing or unsafe: {path}"
        )

    file_stat = path.stat()

    if file_stat.st_uid != 0:
        raise SetupError(
            f"Key file must be owned by root: {path}"
        )

    if file_stat.st_mode & 0o777 != expected_mode:
        raise SetupError(
            f"Incorrect permissions on key file: {path}"
        )


def check_keys():
    logger.info("=" * 64)
    logger.info("SERVER KEY VERIFICATION")
    logger.info("=" * 64)

    check_key_file(PRIVATE_KEY_FILE, 0o600)
    check_key_file(PUBLIC_KEY_FILE, 0o644)

    private_key = PRIVATE_KEY_FILE.read_text(
        encoding="ascii"
    ).strip()

    public_key = PUBLIC_KEY_FILE.read_text(
        encoding="ascii"
    ).strip()

    if not re.fullmatch(KEY_PATTERN, private_key):
        raise SetupError("Invalid private key format.")

    if not re.fullmatch(KEY_PATTERN, public_key):
        raise SetupError("Invalid public key format.")

    result = run_command(
        [str(WG), "pubkey"],
        input_data=private_key + "\n",
    )

    if result.returncode != 0:
        raise SetupError(
            "Unable to derive public key from private key."
        )

    if result.stdout.strip() != public_key:
        raise SetupError(
            "Server key pair verification failed."
        )

    logger.info("[OK] Private key permissions: 600.")
    logger.info("[OK] Public key permissions: 644.")
    logger.info("[OK] Server key pair verified.")

    return private_key


def interface_does_not_exist():
    result = run_command(
        [str(IP), "link", "show", "dev", "wg0"]
    )

    if result.returncode == 0:
        return False

    error_text = (
        (result.stderr or "") + " " + (result.stdout or "")
    ).lower()

    expected_errors = (
        "does not exist",
        "cannot find device",
        "no such device",
    )

    if any(message in error_text for message in expected_errors):
        return True

    raise SetupError(
        "Unable to determine wg0 interface state: "
        + error_text.strip()
    )


def check_interface_state():
    logger.info("=" * 64)
    logger.info("INTERFACE STATE CHECK")
    logger.info("=" * 64)

    if not interface_does_not_exist():
        raise SetupError(
            "wg0 already exists. Refusing to modify it."
        )

    logger.info("[OK] wg0 does not exist.")

    if CONFIG_FILE.is_symlink():
        raise SetupError(
            "Configuration path must not be a symbolic link."
        )

    if CONFIG_FILE.exists():
        raise SetupError(
            "wg0.conf already exists. Refusing to overwrite."
        )

    logger.info("[OK] wg0.conf does not exist.")

    return True


def build_configuration(private_key):
    return (
        "[Interface]\n"
        f"Address = {VPN_ADDRESS}\n"
        f"ListenPort = {LISTEN_PORT}\n"
        f"PrivateKey = {private_key}\n"
        "SaveConfig = false\n"
    )


def create_configuration(content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = None

    try:
        fd = os.open(
            str(CONFIG_FILE),
            flags,
            0o600,
        )

        with os.fdopen(
            fd,
            "w",
            encoding="ascii",
        ) as file:
            fd = None
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.chmod(CONFIG_FILE, 0o600)

    except Exception:
        if fd is not None:
            os.close(fd)

        try:
            if CONFIG_FILE.exists() and not CONFIG_FILE.is_symlink():
                CONFIG_FILE.unlink()
        except OSError:
            logger.error(
                "Could not remove incomplete configuration."
            )

        raise

    logger.info("[OK] wg0.conf created.")
    logger.info("[OK] Configuration permissions set to 600.")


def verify_configuration():
    logger.info("=" * 64)
    logger.info("CONFIGURATION VERIFICATION")
    logger.info("=" * 64)

    if CONFIG_FILE.is_symlink() or not CONFIG_FILE.is_file():
        raise SetupError(
            "wg0.conf is missing or unsafe."
        )

    file_stat = CONFIG_FILE.stat()

    if file_stat.st_uid != 0:
        raise SetupError(
            "wg0.conf must be owned by root."
        )

    if file_stat.st_mode & 0o777 != 0o600:
        raise SetupError(
            "wg0.conf permissions must be 600."
        )

    content = CONFIG_FILE.read_text(
        encoding="ascii"
    )

    required_lines = (
        "[Interface]",
        f"Address = {VPN_ADDRESS}",
        f"ListenPort = {LISTEN_PORT}",
        "PrivateKey = ",
        "SaveConfig = false",
    )

    for line in required_lines:
        if line not in content:
            raise SetupError(
                f"Configuration verification failed: {line}"
            )

    if content.count("[Interface]") != 1:
        raise SetupError(
            "Unexpected interface section count."
        )

    if content.count("PrivateKey = ") != 1:
        raise SetupError(
            "Unexpected private key entry count."
        )

    # Validate wg-quick configuration syntax without
    # creating or activating the wg0 interface.
    result = run_command(
        [str(WG_QUICK), "strip", "wg0"]
    )

    if result.returncode != 0:
        raise SetupError(
            "wg-quick configuration validation failed: "
            + (result.stderr or "").strip()
        )

    logger.info("[OK] Configuration file exists.")
    logger.info("[OK] Configuration owner is root.")
    logger.info("[OK] Configuration permissions are correct.")
    logger.info("[OK] VPN address: %s", VPN_ADDRESS)
    logger.info("[OK] UDP listening port: %s", LISTEN_PORT)
    logger.info("[OK] wg-quick syntax validation passed.")

    return True


def verify_protected_services():
    logger.info("=" * 64)
    logger.info("PROTECTED SERVICES CHECK")
    logger.info("=" * 64)

    for service in PROTECTED_SERVICES:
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

    return True


def verify_interface_not_started():
    if not interface_does_not_exist():
        raise SetupError(
            "wg0 unexpectedly exists after configuration creation."
        )

    logger.info("[OK] wg0 remains inactive and uncreated.")


def main():
    parser = argparse.ArgumentParser(
        description="Prepare WireGuard wg0 configuration."
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create /etc/wireguard/wg0.conf.",
    )

    args = parser.parse_args()

    logger.info("=" * 64)
    logger.info("SERVERGUARD - WIREGUARD INTERFACE")
    logger.info("=" * 64)

    private_key = None
    configuration = None

    try:
        check_environment()
        private_key = check_keys()
        check_interface_state()
        verify_protected_services()

        configuration = build_configuration(private_key)

        if not args.apply:
            logger.info("=" * 64)
            logger.info("DRY-RUN COMPLETED SUCCESSFULLY")
            logger.info("=" * 64)
            logger.info("[INFO] No configuration was created.")
            logger.info(
                "[INFO] Planned VPN address: %s",
                VPN_ADDRESS,
            )
            logger.info(
                "[INFO] Planned UDP port: %s",
                LISTEN_PORT,
            )
            logger.info(
                "[INFO] Run with --apply to create wg0.conf."
            )
            return 0

        create_configuration(configuration)

        # Release references to the private key.
        private_key = None
        configuration = None

        verify_configuration()
        verify_interface_not_started()
        verify_protected_services()

        logger.info("=" * 64)
        logger.info("WIREGUARD CONFIGURATION CREATED")
        logger.info("=" * 64)
        logger.info("[OK] wg0.conf created and verified.")
        logger.info("[INFO] Interface has not been started.")
        logger.info("[INFO] Autostart has not been enabled.")
        logger.info("[INFO] Firewall has not been modified.")
        logger.info("[INFO] Routing has not been modified.")

        return 0

    except SetupError as exc:
        logger.error("[ERROR] %s", exc)
        return 1

    except Exception:
        logger.exception(
            "Unexpected configuration error."
        )
        return 1

    finally:
        private_key = None
        configuration = None


if __name__ == "__main__":
    sys.exit(main())
