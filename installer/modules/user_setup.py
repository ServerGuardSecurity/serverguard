
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - User Setup Module

Version: 1.3.0

Responsibilities:
    - Create the dedicated ServerGuard system group.
    - Create the dedicated ServerGuard system user.
    - Configure the user's primary group.
    - Create required ServerGuard directories.
    - Set directory ownership and permissions.
    - Verify service-user access.
    - Inspect systemd service configuration when available.

Modes:
    Default:
        Provision the user, group and directories.
        Correct ownership and permissions.
        Verify the resulting configuration.

    --dry-run:
        Show planned changes without modifying the system.

    --verify:
        Perform read-only verification.
        Returns exit code 0 if critical checks pass.

Safety:
    - Does not delete users or groups.
    - Does not change passwords.
    - Does not change UID.
    - Does not change the shell of an existing user.
    - Does not modify unrelated directories.
    - Does not install or restart services.
    - Does not recursively modify directory contents.
"""

import argparse
import grp
import logging
import os
import pwd
import stat
import subprocess
import sys

from pathlib import Path
from typing import Any, Dict, Optional


# ============================================================
# CONFIGURATION
# ============================================================

APP_NAME = "ServerGuard Central"
VERSION = "1.3.0"

SERVICE_USER = "serverguard"
SERVICE_GROUP = "serverguard"
SERVICE_NAME = "serverguard-central.service"

SERVICE_SHELL = "/usr/sbin/nologin"

DIRECTORIES = {
    "application": Path("/opt/serverguard-central"),
    "configuration": Path("/etc/serverguard-central"),
    "logs": Path("/var/log/serverguard-central"),
    "data": Path("/var/lib/serverguard-central"),
}

EXPECTED_OWNERSHIP = {
    "application": ("root", "serverguard"),
    "configuration": ("root", "serverguard"),
    "logs": ("root", "root"),
    "data": ("serverguard", "serverguard"),
}

EXPECTED_MODES = {
    "application": 0o750,
    "configuration": 0o750,
    "logs": 0o755,
    "data": 0o750,
}


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger("serverguard.user_setup")


def setup_logger() -> None:
    if logger.handlers:
        return

    logger.setLevel(logging.INFO)

    handler = logging.StreamHandler(sys.stdout)

    handler.setFormatter(
        logging.Formatter(
            "[USER SETUP] %(levelname)s: %(message)s"
        )
    )

    logger.addHandler(handler)


# ============================================================
# SYSTEM HELPERS
# ============================================================

def run_command(
    command: list,
    timeout: int = 30
) -> subprocess.CompletedProcess:

    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

    except subprocess.TimeoutExpired:
        logger.error(
            "Command timed out: %s",
            " ".join(command)
        )

        return subprocess.CompletedProcess(
            command,
            returncode=124,
            stdout="",
            stderr="Command timed out."
        )

    except OSError as error:
        logger.error(
            "Cannot execute command '%s': %s",
            command[0],
            error
        )

        return subprocess.CompletedProcess(
            command,
            returncode=127,
            stdout="",
            stderr=str(error)
        )


def is_root() -> bool:
    return os.geteuid() == 0


def get_user():
    try:
        return pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return None


def get_group():
    try:
        return grp.getgrnam(SERVICE_GROUP)
    except KeyError:
        return None


def get_account_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def get_group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def format_mode(mode: int) -> str:
    return format(mode & 0o777, "03o")


def is_safe_directory_target(path: Path) -> bool:
    """
    Reject symlink targets and non-directory existing targets.
    """

    try:
        st = path.lstat()

    except FileNotFoundError:
        return True

    except OSError as error:
        logger.error(
            "Cannot inspect path %s: %s",
            path,
            error
        )
        return False

    if stat.S_ISLNK(st.st_mode):
        logger.error(
            "Refusing to configure symbolic link: %s",
            path
        )
        return False

    if not stat.S_ISDIR(st.st_mode):
        logger.error(
            "Path exists but is not a directory: %s",
            path
        )
        return False

    return True


# ============================================================
# GROUP PROVISIONING
# ============================================================

def create_service_group(dry_run: bool = False) -> bool:

    logger.info(
        "Configuring system group '%s'...",
        SERVICE_GROUP
    )

    group = get_group()

    if group is not None:
        logger.info(
            "Group already exists. GID: %s",
            group.gr_gid
        )
        return True

    if dry_run:
        logger.info(
            "[DRY-RUN] Would create system group '%s'.",
            SERVICE_GROUP
        )
        return True

    result = run_command([
        "groupadd",
        "--system",
        SERVICE_GROUP
    ])

    if result.returncode != 0:

        logger.error(
            "Failed to create group '%s': %s",
            SERVICE_GROUP,
            result.stderr.strip()
        )

        return False

    logger.info(
        "System group '%s' created successfully.",
        SERVICE_GROUP
    )

    return get_group() is not None


# ============================================================
# USER PROVISIONING
# ============================================================

def create_service_user(dry_run: bool = False) -> bool:

    logger.info(
        "Configuring system user '%s'...",
        SERVICE_USER
    )

    user = get_user()
    group = get_group()

    if group is None:
        logger.error(
            "Cannot configure user without group '%s'.",
            SERVICE_GROUP
        )
        return False

    if user is None:

        if dry_run:
            logger.info(
                "[DRY-RUN] Would create system user '%s'.",
                SERVICE_USER
            )
            return True

        result = run_command([
            "useradd",
            "--system",
            "--gid", SERVICE_GROUP,
            "--home-dir", str(DIRECTORIES["data"]),
            "--no-create-home",
            "--shell", SERVICE_SHELL,
            SERVICE_USER
        ])

        if result.returncode != 0:

            logger.error(
                "Failed to create user '%s': %s",
                SERVICE_USER,
                result.stderr.strip()
            )

            return False

        logger.info(
            "System user '%s' created successfully.",
            SERVICE_USER
        )

        user = get_user()

        if user is None:
            logger.error(
                "User creation command completed, "
                "but account cannot be found."
            )
            return False

    else:

        logger.info(
            "User already exists. UID: %s",
            user.pw_uid
        )

        if user.pw_uid >= 1000:
            logger.warning(
                "Existing user has UID >= 1000. "
                "It will not be converted to a system UID."
            )

        if user.pw_shell != SERVICE_SHELL:
            logger.warning(
                "Existing user shell is '%s'. "
                "It will not be changed automatically.",
                user.pw_shell
            )

        if user.pw_gid != group.gr_gid:

            logger.warning(
                "Primary group mismatch. "
                "Expected '%s'.",
                SERVICE_GROUP
            )

            if dry_run:

                logger.info(
                    "[DRY-RUN] Would change primary group "
                    "of '%s' to '%s'.",
                    SERVICE_USER,
                    SERVICE_GROUP
                )

            else:

                result = run_command([
                    "usermod",
                    "--gid", SERVICE_GROUP,
                    SERVICE_USER
                ])

                if result.returncode != 0:

                    logger.error(
                        "Failed to change primary group: %s",
                        result.stderr.strip()
                    )

                    return False

                logger.info(
                    "Primary group changed to '%s'.",
                    SERVICE_GROUP
                )

    return True


# ============================================================
# DIRECTORY PROVISIONING
# ============================================================

def create_directory(
    name: str,
    path: Path,
    dry_run: bool = False
) -> bool:

    logger.info(
        "Configuring directory: %s",
        path
    )

    if not is_safe_directory_target(path):
        return False

    if not path.exists():

        if dry_run:

            logger.info(
                "[DRY-RUN] Would create directory: %s",
                path
            )

        else:

            try:
                path.mkdir(
                    parents=True,
                    exist_ok=True
                )

                logger.info(
                    "Directory created: %s",
                    path
                )

            except OSError as error:

                logger.error(
                    "Failed to create directory %s: %s",
                    path,
                    error
                )

                return False

    expected_owner, expected_group = EXPECTED_OWNERSHIP[name]
    expected_mode = EXPECTED_MODES[name]

    owner = get_user_by_name(expected_owner)
    group = get_group_by_name(expected_group)

    if owner is None:
        logger.error(
            "Required owner does not exist: %s",
            expected_owner
        )
        return False

    if group is None:
        logger.error(
            "Required group does not exist: %s",
            expected_group
        )
        return False

    if dry_run:

        logger.info(
            "[DRY-RUN] Would set ownership %s:%s on %s.",
            expected_owner,
            expected_group,
            path
        )

        logger.info(
            "[DRY-RUN] Would set mode %s on %s.",
            format_mode(expected_mode),
            path
        )

        return True

    try:

        os.chown(
            path,
            owner,
            group
        )

        os.chmod(
            path,
            expected_mode
        )

    except OSError as error:

        logger.error(
            "Failed to configure directory %s: %s",
            path,
            error
        )

        return False

    logger.info(
        "Ownership configured: %s:%s",
        expected_owner,
        expected_group
    )

    logger.info(
        "Permissions configured: %s",
        format_mode(expected_mode)
    )

    return True


def get_user_by_name(name: str):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def get_group_by_name(name: str):
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def configure_directories(
    dry_run: bool = False
) -> bool:

    logger.info(
        "Creating and configuring ServerGuard directories..."
    )

    results = []

    for name, path in DIRECTORIES.items():

        result = create_directory(
            name,
            path,
            dry_run=dry_run
        )

        results.append(result)

    return all(results)


# ============================================================
# USER/GROUP VERIFICATION
# ============================================================

def verify_user_group_relationship() -> bool:

    user = get_user()
    group = get_group()

    if user is None or group is None:
        return False

    if user.pw_gid != group.gr_gid:

        logger.error(
            "Primary group mismatch: user '%s' GID %s; "
            "expected GID %s.",
            SERVICE_USER,
            user.pw_gid,
            group.gr_gid
        )

        return False

    try:

        supplementary_groups = os.getgrouplist(
            SERVICE_USER,
            user.pw_gid
        )

    except OSError as error:

        logger.error(
            "Cannot inspect supplementary groups: %s",
            error
        )

        return False

    if group.gr_gid not in supplementary_groups:
        logger.error(
            "Service group is missing from the user's group list."
        )
        return False

    logger.info(
        "User/group relationship verified."
    )

    return True


# ============================================================
# DIRECTORY VERIFICATION
# ============================================================

def inspect_directory(
    name: str,
    path: Path
) -> Dict[str, Any]:

    result = {
        "name": name,
        "path": str(path),
        "exists": False,
        "is_directory": False,
        "owner": None,
        "group": None,
        "mode": None,
        "ownership_ok": False,
        "mode_ok": False,
    }

    if not path.exists():

        logger.error(
            "Directory does not exist: %s",
            path
        )

        return result

    if path.is_symlink():

        logger.error(
            "Directory is a symbolic link: %s",
            path
        )

        return result

    if not path.is_dir():

        logger.error(
            "Path is not a directory: %s",
            path
        )

        return result

    try:
        st = path.stat()

    except OSError as error:

        logger.error(
            "Cannot inspect directory %s: %s",
            path,
            error
        )

        return result

    owner = get_account_name(st.st_uid)
    group = get_group_name(st.st_gid)
    mode = format_mode(st.st_mode)

    expected_owner, expected_group = EXPECTED_OWNERSHIP[name]
    expected_mode = format_mode(EXPECTED_MODES[name])

    result.update({
        "exists": True,
        "is_directory": True,
        "owner": owner,
        "group": group,
        "mode": mode,
        "ownership_ok": (
            owner == expected_owner
            and group == expected_group
        ),
        "mode_ok": mode == expected_mode,
    })

    logger.info(
        "Directory: %s",
        path
    )

    logger.info(
        "  Owner: %s",
        owner
    )

    logger.info(
        "  Group: %s",
        group
    )

    logger.info(
        "  Mode: %s",
        mode
    )

    if not result["ownership_ok"]:

        logger.warning(
            "Unexpected ownership. Expected %s:%s.",
            expected_owner,
            expected_group
        )

    if not result["mode_ok"]:

        logger.warning(
            "Unexpected permissions. Expected %s.",
            expected_mode
        )

    return result


def check_directories() -> Dict[str, Dict[str, Any]]:

    logger.info(
        "Inspecting ServerGuard directories..."
    )

    results = {}

    for name, path in DIRECTORIES.items():

        results[name] = inspect_directory(
            name,
            path
        )

    return results


# ============================================================
# SERVICE USER ACCESS
# ============================================================

def check_user_access(
    path: Path,
    access_type: str
) -> bool:

    access_flags = {
        "read": "-r",
        "write": "-w",
        "execute": "-x",
    }

    flag = access_flags.get(access_type)

    if flag is None:
        raise ValueError(
            "Unsupported access type: {}".format(
                access_type
            )
        )

    result = run_command([
        "runuser",
        "-u",
        SERVICE_USER,
        "--",
        "test",
        flag,
        str(path)
    ])

    return result.returncode == 0


def check_service_access() -> bool:

    logger.info(
        "Checking access as '%s'...",
        SERVICE_USER
    )

    required_access = {
        "application": ("read", "execute"),
        "configuration": ("read", "execute"),
        "data": ("read", "write", "execute"),
    }

    all_ok = True

    for directory_name, access_types in required_access.items():

        path = DIRECTORIES[directory_name]

        if not path.is_dir():

            logger.error(
                "Cannot check access: %s is unavailable.",
                path
            )

            all_ok = False
            continue

        for access_type in access_types:

            if check_user_access(
                path,
                access_type
            ):

                logger.info(
                    "%s: %s access OK.",
                    directory_name,
                    access_type
                )

            else:

                logger.error(
                    "%s: missing %s access for '%s'.",
                    directory_name,
                    access_type,
                    SERVICE_USER
                )

                all_ok = False

    log_directory = DIRECTORIES["logs"]

    if log_directory.is_dir():

        if check_user_access(
            log_directory,
            "write"
        ):

            logger.info(
                "Log directory: write access OK."
            )

        else:

            logger.warning(
                "Service user cannot write to log directory. "
                "This may be intentional if logging uses journald."
            )

    return all_ok


# ============================================================
# SYSTEMD CHECK
# ============================================================

def check_systemd_service() -> bool:

    logger.info(
        "Checking systemd service configuration..."
    )

    result = run_command([
        "systemctl",
        "show",
        SERVICE_NAME,
        "--property=LoadState",
        "--property=User",
        "--property=Group",
    ])

    if result.returncode != 0:

        logger.warning(
            "Cannot inspect systemd service: %s",
            result.stderr.strip()
        )

        return False

    properties = {}

    for line in result.stdout.splitlines():

        if "=" in line:

            key, value = line.split(
                "=",
                1
            )

            properties[key] = value

    if properties.get("LoadState") != "loaded":

        logger.warning(
            "Systemd service is not loaded."
        )

        return False

    service_user = properties.get("User", "")
    service_group = properties.get("Group", "")

    logger.info(
        "Service User: %s",
        service_user or "(default)"
    )

    logger.info(
        "Service Group: %s",
        service_group or "(default)"
    )

    if service_user != SERVICE_USER:

        logger.warning(
            "Unexpected systemd User. Expected '%s'.",
            SERVICE_USER
        )

        return False

    if service_group != SERVICE_GROUP:

        logger.warning(
            "Unexpected systemd Group. Expected '%s'.",
            SERVICE_GROUP
        )

        return False

    logger.info(
        "Systemd service account configuration is correct."
    )

    return True


# ============================================================
# SUMMARY
# ============================================================

def print_summary(
    passed: int,
    failed: int,
    warnings: int
) -> None:

    logger.info("=" * 60)
    logger.info("USER SETUP SUMMARY")
    logger.info("=" * 60)

    logger.info("Passed:   %s", passed)
    logger.info("Failed:   %s", failed)
    logger.info("Warnings: %s", warnings)

    if failed == 0:

        if warnings:

            logger.warning(
                "USER SETUP COMPLETED WITH %s WARNING(S).",
                warnings
            )

        else:

            logger.info(
                "USER SETUP COMPLETED SUCCESSFULLY."
            )

    else:

        logger.error(
            "USER SETUP FAILED."
        )

    logger.info("=" * 60)


# ============================================================
# VERIFY MODE
# ============================================================

def execute_verify() -> bool:

    setup_logger()

    logger.info("=" * 60)
    logger.info(
        "%s - USER CONFIGURATION VERIFICATION",
        APP_NAME
    )
    logger.info("Version: %s", VERSION)
    logger.info("MODE: READ-ONLY")
    logger.info("=" * 60)

    passed = 0
    failed = 0
    warnings = 0

    if not is_root():

        logger.error(
            "Verification must be executed as root."
        )

        return False

    passed += 1

    if get_user() is not None:
        passed += 1
        logger.info("Service user exists.")
    else:
        failed += 1
        logger.error("Service user does not exist.")

    if get_group() is not None:
        passed += 1
        logger.info("Service group exists.")
    else:
        failed += 1
        logger.error("Service group does not exist.")

    if verify_user_group_relationship():
        passed += 1
    else:
        failed += 1

    directory_results = check_directories()

    directories_ok = all(
        result["exists"]
        and result["is_directory"]
        for result in directory_results.values()
    )

    if directories_ok:
        passed += 1
    else:
        failed += 1

    for result in directory_results.values():

        if not result["exists"]:
            continue

        if not result["ownership_ok"]:
            warnings += 1

        if not result["mode_ok"]:
            warnings += 1

    if get_user() is not None:

        if check_service_access():
            passed += 1
        else:
            failed += 1

    else:

        failed += 1

    if not check_systemd_service():
        warnings += 1

    print_summary(
        passed,
        failed,
        warnings
    )

    return failed == 0


# ============================================================
# SETUP MODE
# ============================================================

def execute_setup(
    dry_run: bool = False
) -> bool:

    setup_logger()

    logger.info("=" * 60)
    logger.info(
        "%s - USER AND DIRECTORY SETUP",
        APP_NAME
    )
    logger.info("Version: %s", VERSION)

    if dry_run:
        logger.info("MODE: DRY-RUN")
    else:
        logger.info("MODE: PROVISIONING")

    logger.info("=" * 60)

    if not is_root():

        logger.error(
            "This module must be executed as root."
        )

        return False

    passed = 0
    failed = 0
    warnings = 0

    # --------------------------------------------------------
    # 1. GROUP
    # --------------------------------------------------------

    if create_service_group(
        dry_run=dry_run
    ):
        passed += 1
    else:
        failed += 1

    if failed:
        print_summary(
            passed,
            failed,
            warnings
        )
        return False

    # --------------------------------------------------------
    # 2. USER
    # --------------------------------------------------------

    if create_service_user(
        dry_run=dry_run
    ):
        passed += 1
    else:
        failed += 1

    if failed:
        print_summary(
            passed,
            failed,
            warnings
        )
        return False

    # --------------------------------------------------------
    # 3. DIRECTORIES
    # --------------------------------------------------------

    if configure_directories(
        dry_run=dry_run
    ):
        passed += 1
    else:
        failed += 1

    if failed:

        print_summary(
            passed,
            failed,
            warnings
        )

        return False

    # --------------------------------------------------------
    # 4. VERIFICATION
    # --------------------------------------------------------

    if dry_run:

        logger.info(
            "Dry-run completed. No system changes were made."
        )

        print_summary(
            passed,
            failed,
            warnings
        )

        return True

    if verify_user_group_relationship():
        passed += 1
    else:
        failed += 1

    directory_results = check_directories()

    directories_ok = all(
        result["exists"]
        and result["is_directory"]
        and result["ownership_ok"]
        and result["mode_ok"]
        for result in directory_results.values()
    )

    if directories_ok:
        passed += 1
    else:
        failed += 1

    if check_service_access():
        passed += 1
    else:
        failed += 1

    # systemd is not required during initial provisioning.

    if check_systemd_service():
        passed += 1
    else:
        warnings += 1

        logger.warning(
            "Systemd service is not ready yet. "
            "This is acceptable during initial VPS preparation."
        )

    # --------------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------------

    print_summary(
        passed,
        failed,
        warnings
    )

    if failed == 0:

        logger.info(
            "ServerGuard service account and directory "
            "preparation completed."
        )

    return failed == 0


# ============================================================
# PUBLIC ENTRY POINTS
# ============================================================

def run(options: Optional[Any] = None) -> bool:

    dry_run = False

    if options is not None:

        dry_run = getattr(
            options,
            "dry_run",
            False
        )

    return execute_setup(
        dry_run=dry_run
    )


def run_verify() -> bool:
    return execute_verify()


# ============================================================
# STANDALONE
# ============================================================

def main() -> int:

    parser = argparse.ArgumentParser(
        description=(
            "ServerGuard Central user, group "
            "and directory provisioning"
        )
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Show planned changes without "
            "modifying the system"
        )
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Perform read-only configuration verification"
        )
    )

    args = parser.parse_args()

    if args.verify:
        return 0 if run_verify() else 1

    return 0 if run(args) else 1


if __name__ == "__main__":
    sys.exit(main())
