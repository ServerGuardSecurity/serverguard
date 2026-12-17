
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard - WireGuard Server Key Generation

Responsibilities:
    - Verify root privileges and WireGuard utilities.
    - Generate server private/public key pair.
    - Store keys securely in /etc/wireguard.

Safety:
    - Dry-run by default.
    - Requires --apply to generate keys.
    - Never overwrites existing keys.
    - Never prints private key contents.
    - Does not create wg0.conf.
    - Does not create or activate wg0.
    - Does not modify firewall or routing.
"""

import argparse
import logging
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


LOG_FORMAT = (
    "%(asctime)s [%(levelname)s] %(message)s"
)

logging.basicConfig(
    level=logging.INFO,
    format=LOG_FORMAT,
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger("ServerGuard.WireGuard.Keys")

WIREGUARD_DIR = Path("/etc/wireguard")

PRIVATE_KEY_FILE = WIREGUARD_DIR / "server_private.key"
PUBLIC_KEY_FILE = WIREGUARD_DIR / "server_public.key"

WG_COMMAND = "/usr/bin/wg"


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


def check_environment():
    logger.info("=" * 64)
    logger.info("ENVIRONMENT CHECK")
    logger.info("=" * 64)

    if os.geteuid() != 0:
        raise SetupError("Root privileges are required.")

    logger.info("[OK] Root privileges confirmed.")

    if not Path(WG_COMMAND).is_file():
        raise SetupError(
            f"WireGuard utility not found: {WG_COMMAND}"
        )

    result = run_command([WG_COMMAND, "--version"])

    if result.returncode != 0:
        raise SetupError("WireGuard utility check failed.")

    logger.info("[OK] WireGuard utility is available.")
    logger.info("[INFO] %s", result.stdout.strip())

    if WIREGUARD_DIR.is_symlink():
        raise SetupError(
            "/etc/wireguard must not be a symbolic link."
        )

    if WIREGUARD_DIR.exists():
        if not WIREGUARD_DIR.is_dir():
            raise SetupError(
                "/etc/wireguard exists but is not a directory."
            )

        logger.info("[OK] WireGuard directory exists.")
    else:
        logger.info(
            "[INFO] WireGuard directory will be created."
        )

    return True


def check_existing_keys():
    logger.info("=" * 64)
    logger.info("EXISTING KEY CHECK")
    logger.info("=" * 64)

    for key_file in (
        PRIVATE_KEY_FILE,
        PUBLIC_KEY_FILE,
    ):
        if key_file.is_symlink():
            raise SetupError(
                f"Refusing symbolic link: {key_file}"
            )

        if key_file.exists():
            raise SetupError(
                f"Key file already exists: {key_file}. "
                "Automatic overwrite is prohibited."
            )

        logger.info(
            "[OK] File does not exist: %s",
            key_file,
        )

    return True


def generate_key_pair():
    logger.info("=" * 64)
    logger.info("GENERATING SERVER KEY PAIR")
    logger.info("=" * 64)

    private_result = run_command([WG_COMMAND, "genkey"])

    if private_result.returncode != 0:
        raise SetupError(
            "Private key generation failed."
        )

    private_key = private_result.stdout.strip()

    if not re.fullmatch(
        r"[A-Za-z0-9+/]{43}=",
        private_key,
    ):
        raise SetupError(
            "Generated private key has an invalid format."
        )

    public_result = run_command(
        [WG_COMMAND, "pubkey"],
        input_data=private_key + "\n",
    )

    if public_result.returncode != 0:
        raise SetupError(
            "Public key generation failed."
        )

    public_key = public_result.stdout.strip()

    if not re.fullmatch(
        r"[A-Za-z0-9+/]{43}=",
        public_key,
    ):
        raise SetupError(
            "Generated public key has an invalid format."
        )

    logger.info("[OK] Private key generated in memory.")
    logger.info("[OK] Public key derived successfully.")

    return private_key, public_key


def write_secure_file(path, content, mode):
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
    )

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(
        str(path),
        flags,
        mode,
    )

    try:
        with os.fdopen(fd, "w", encoding="ascii") as file:
            file.write(content + "\n")
            file.flush()
            os.fsync(file.fileno())
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass

        raise

    os.chmod(path, mode)


def save_key_pair(private_key, public_key):
    created_files = []

    try:
        if WIREGUARD_DIR.is_symlink():
            raise SetupError(
                "WireGuard directory became a symbolic link."
            )

        WIREGUARD_DIR.mkdir(
            mode=0o700,
            parents=True,
            exist_ok=True,
        )

        if not WIREGUARD_DIR.is_dir():
            raise SetupError(
                "WireGuard path is not a directory."
            )

        os.chmod(WIREGUARD_DIR, 0o700)

        logger.info(
            "[OK] Directory permissions set to 700."
        )

        write_secure_file(
            PRIVATE_KEY_FILE,
            private_key,
            0o600,
        )
        created_files.append(PRIVATE_KEY_FILE)

        logger.info(
            "[OK] Private key saved with permissions 600."
        )

        write_secure_file(
            PUBLIC_KEY_FILE,
            public_key,
            0o644,
        )
        created_files.append(PUBLIC_KEY_FILE)

        logger.info(
            "[OK] Public key saved with permissions 644."
        )

        os.chmod(WIREGUARD_DIR, 0o700)

    except Exception:
        for path in created_files:
            try:
                path.unlink()
            except OSError:
                logger.error(
                    "Could not remove incomplete file: %s",
                    path,
                )

        raise


def verify_saved_keys():
    logger.info("=" * 64)
    logger.info("SAVED KEY VERIFICATION")
    logger.info("=" * 64)

    if WIREGUARD_DIR.stat().st_mode & 0o777 != 0o700:
        raise SetupError(
            "Incorrect /etc/wireguard permissions."
        )

    if PRIVATE_KEY_FILE.stat().st_mode & 0o777 != 0o600:
        raise SetupError(
            "Private key permissions must be 600."
        )

    if PUBLIC_KEY_FILE.stat().st_mode & 0o777 != 0o644:
        raise SetupError(
            "Public key permissions must be 644."
        )

    private_key = PRIVATE_KEY_FILE.read_text(
        encoding="ascii"
    ).strip()

    public_key = PUBLIC_KEY_FILE.read_text(
        encoding="ascii"
    ).strip()

    if not re.fullmatch(
        r"[A-Za-z0-9+/]{43}=",
        private_key,
    ):
        raise SetupError(
            "Saved private key format is invalid."
        )

    if not re.fullmatch(
        r"[A-Za-z0-9+/]{43}=",
        public_key,
    ):
        raise SetupError(
            "Saved public key format is invalid."
        )

    result = run_command(
        [WG_COMMAND, "pubkey"],
        input_data=private_key + "\n",
    )

    if result.returncode != 0:
        raise SetupError(
            "Cannot verify public key against private key."
        )

    if result.stdout.strip() != public_key:
        raise SetupError(
            "Private/public key pair verification failed."
        )

    logger.info("[OK] Both key files exist.")
    logger.info("[OK] File permissions are correct.")
    logger.info("[OK] Private/public key pair matches.")

    # Public key is safe to display.
    logger.info(
        "[INFO] Server public key: %s",
        public_key,
    )

    return True


def verify_no_interface_or_config():
    logger.info("=" * 64)
    logger.info("CONFIGURATION ISOLATION CHECK")
    logger.info("=" * 64)

    config_file = WIREGUARD_DIR / "wg0.conf"

    if config_file.exists():
        raise SetupError(
            "Unexpected wg0.conf detected."
        )

    result = run_command(
        ["ip", "link", "show", "wg0"]
    )

    if result.returncode == 0:
        raise SetupError(
            "Unexpected wg0 interface already exists."
        )

    logger.info("[OK] wg0.conf has not been created.")
    logger.info("[OK] wg0 interface has not been created.")

    return True


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Generate secure WireGuard server keys."
        )
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Generate and save keys.",
    )

    args = parser.parse_args()

    logger.info("=" * 64)
    logger.info("SERVERGUARD - WIREGUARD SERVER KEYS")
    logger.info("=" * 64)

    try:
        check_environment()
        check_existing_keys()
        verify_no_interface_or_config()

        if not args.apply:
            logger.info("=" * 64)
            logger.info("DRY-RUN COMPLETED SUCCESSFULLY")
            logger.info("=" * 64)
            logger.info(
                "[INFO] No keys were generated or saved."
            )
            logger.info(
                "[INFO] Run with --apply to generate keys."
            )
            return 0

        private_key, public_key = generate_key_pair()

        save_key_pair(
            private_key,
            public_key,
        )

        # Do not retain the private key in local variables
        # longer than necessary.
        private_key = None

        verify_saved_keys()
        verify_no_interface_or_config()

        logger.info("=" * 64)
        logger.info("WIREGUARD SERVER KEY SETUP COMPLETED")
        logger.info("=" * 64)
        logger.info(
            "[OK] Server key pair generated and verified."
        )
        logger.info(
            "[OK] Private key was not printed."
        )
        logger.info(
            "[INFO] Interface creation was not performed."
        )
        logger.info(
            "[INFO] VPN autostart was not enabled."
        )

        return 0

    except SetupError as exc:
        logger.error("[ERROR] %s", exc)
        return 1

    except Exception:
        logger.exception(
            "Unexpected error during key generation."
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
