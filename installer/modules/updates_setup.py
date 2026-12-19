
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - Ubuntu System Updates
Module: updates_setup.py

VERSION: 1.2.1

MODES:

    --dry-run
        Refresh APT indexes and display available updates.
        No packages are installed.

    --apply
        Refresh APT indexes and install available updates.

    --verify
        Perform read-only verification of the Ubuntu package manager.
        Does not refresh indexes, install, remove or modify packages.

SAFETY:

    - Ubuntu Server LTS 24.04 and 26.04.
    - Root privileges required.
    - Uses ordinary apt update.
    - Uses ordinary apt upgrade -y.
    - Does not use full-upgrade.
    - Does not use autoremove.
    - Does not intentionally remove packages.
    - Does not create backups.
    - Does not check ServerGuard services.
    - Does not check PostgreSQL or WireGuard.
    - Does not reboot automatically.

VERIFY CHECKS:

    - Root privileges.
    - Supported Ubuntu release.
    - Required package-manager commands.
    - Active APT/DPKG operations.
    - APT/DPKG lock status.
    - dpkg --audit.
    - apt-get check.
    - Available updates (simulation only).
    - Reboot requirement.

EXIT CODES:

    0 - Operation completed successfully.
        In --verify mode, warnings do not cause failure.

    1 - Operation failed or a critical verification check failed.
"""

import argparse
import logging
import os
import re
import shutil
import subprocess
import sys
import time

from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

VERSION = "1.2.1"

# The API needs Python 3.11 or newer (see PYTHON_PACKAGES in setup_https.py).
# Ubuntu 22.04 has Python 3.10: say so now, not at the end of the setup.
SUPPORTED_UBUNTU_RELEASES = {
    "24.04",
    "26.04",
}

LOG_DIR = Path(
    "/var/log/serverguard-installer"
)

LOG_FILE = LOG_DIR / "updates_setup.log"

COMMAND_TIMEOUT = 14400
VERIFY_COMMAND_TIMEOUT = 600
DPKG_AUDIT_TIMEOUT = 120

# A new VPS installs its own updates right after the first start (cloud-init,
# apt-daily, unattended-upgrades). Wait for them instead of failing.
PACKAGE_MANAGER_WAIT_SECONDS = 1200
PACKAGE_MANAGER_POLL_SECONDS = 10
CLOUD_INIT_TIMEOUT = 600

# Covers a package operation that starts between the check and our command.
APT_LOCK_OPTIONS = [
    "-o",
    "DPkg::Lock::Timeout=600",
]

# Nobody is there to answer questions about changed configuration files:
# keep the current file, use the new default only for untouched ones.
DPKG_CONFFILE_OPTIONS = [
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
]

# Processes which can perform actual package operations.
#
# packagekitd and aptd are intentionally excluded here:
# they are background services and their presence alone
# does not mean that a package installation is running.
#
# Their actual use of APT/DPKG locks is checked separately.

PACKAGE_OPERATION_PROCESSES = {
    "apt",
    "apt-get",
    "dpkg",
    "unattended-upgr",
    "apt.systemd.daily",
}

# APT/DPKG lock files.
#
# The existence of these files does NOT mean that a lock
# is currently held. We check active holders with fuser.

PACKAGE_LOCK_FILES = [
    Path("/var/lib/dpkg/lock-frontend"),
    Path("/var/lib/dpkg/lock"),
    Path("/var/lib/apt/lists/lock"),
    Path("/var/cache/apt/archives/lock"),
]


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger(
    "ServerGuardUpdates"
)


def setup_logging():

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(
                LOG_FILE,
                encoding="utf-8",
            ),
            logging.StreamHandler(sys.stdout),
        ],
        force=True,
    )

    try:
        os.chmod(
            LOG_FILE,
            0o600,
        )
    except OSError:
        pass


# ============================================================
# COMMAND EXECUTION
# ============================================================

def run_command(
    command,
    timeout=COMMAND_TIMEOUT,
    env=None,
    check=True,
):

    command = [
        str(item)
        for item in command
    ]

    logger.info(
        "COMMAND: %s",
        " ".join(command),
    )

    environment = os.environ.copy()

    environment["LC_ALL"] = "C"
    environment["LANG"] = "C"

    if env:
        environment.update(env)

    try:

        result = subprocess.run(
            command,
            cwd="/",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            env=environment,
            check=False,
        )

        output = result.stdout or ""

        if output:

            for line in output.rstrip().splitlines():

                logger.info(
                    "%s",
                    line,
                )

        if check and result.returncode != 0:

            raise RuntimeError(
                f"Command failed with exit code "
                f"{result.returncode}: "
                + " ".join(command)
            )

        return result

    except subprocess.TimeoutExpired as exc:

        raise RuntimeError(
            "Command timed out: "
            + " ".join(command)
        ) from exc

    except OSError as exc:

        raise RuntimeError(
            f"Cannot execute command "
            f"{' '.join(command)}: {exc}"
        ) from exc


# ============================================================
# BASIC SYSTEM CHECKS
# ============================================================

def check_root():

    if os.geteuid() != 0:

        raise RuntimeError(
            "Run this script as root."
        )

    logger.info(
        "[PASS] Root privileges confirmed."
    )


def read_os_release():

    os_release = Path(
        "/etc/os-release"
    )

    if not os_release.is_file():

        raise RuntimeError(
            "/etc/os-release not found."
        )

    values = {}

    for line in os_release.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():

        if "=" not in line:
            continue

        key, value = line.split(
            "=",
            1,
        )

        values[key] = (
            value.strip()
            .strip('"')
            .strip("'")
        )

    return values


def check_ubuntu():

    values = read_os_release()

    if values.get("ID") != "ubuntu":

        raise RuntimeError(
            "Ubuntu Server is required."
        )

    version = values.get(
        "VERSION_ID",
        "",
    )

    if version not in SUPPORTED_UBUNTU_RELEASES:

        raise RuntimeError(
            f"Unsupported Ubuntu version: {version}. "
            "Install ServerGuard Central on Ubuntu Server 24.04 or 26.04."
        )

    logger.info(
        "[PASS] Operating system: %s",
        values.get(
            "PRETTY_NAME",
            "Ubuntu",
        ),
    )

    return version


def check_dependencies():

    required = [
        "apt-get",
        "dpkg",
    ]

    for command in required:

        if shutil.which(command) is None:

            raise RuntimeError(
                f"Required command not found: {command}"
            )

    logger.info(
        "[PASS] Required package-manager commands are available."
    )


# ============================================================
# PROCESS INFORMATION
# ============================================================

def read_process_information(process_dir):

    comm_file = process_dir / "comm"
    cmdline_file = process_dir / "cmdline"

    try:

        process_name = comm_file.read_text(
            encoding="utf-8",
            errors="replace",
        ).strip()

    except (OSError, ProcessLookupError):

        return None, None

    try:

        raw_cmdline = cmdline_file.read_bytes()

        cmdline = raw_cmdline.replace(
            b"\x00",
            b" ",
        ).decode(
            "utf-8",
            errors="replace",
        ).strip()

    except (OSError, ProcessLookupError):

        cmdline = ""

    return process_name, cmdline


# ============================================================
# ACTIVE PACKAGE MANAGER PROCESS DETECTION
# ============================================================

def is_real_package_operation(process_name, cmdline):

    normalized_name = (
        process_name.strip().lower()
    )

    normalized_cmdline = (
        cmdline.strip().lower()
    )

    # --------------------------------------------------------
    # Ignore unattended-upgrade shutdown waiter.
    #
    # Example:
    # /usr/bin/python3
    # /usr/share/unattended-upgrades/
    # unattended-upgrade-shutdown --wait-for-signal
    #
    # This process waits for shutdown signals. It does not
    # itself indicate that packages are being installed.
    # --------------------------------------------------------

    if (
        "unattended-upgrade-shutdown" in normalized_cmdline
        and "--wait-for-signal" in normalized_cmdline
    ):

        return False

    # --------------------------------------------------------
    # Actual APT/DPKG processes.
    # --------------------------------------------------------

    if normalized_name in {
        "apt",
        "apt-get",
        "dpkg",
    }:

        return True

    # --------------------------------------------------------
    # unattended-upgrade.
    #
    # The Linux process name may be truncated to:
    # unattended-upgr
    #
    # The shutdown waiter has already been excluded above.
    # --------------------------------------------------------

    if normalized_name == "unattended-upgr":

        if not normalized_cmdline:
            return True

        if "unattended-upgrade" in normalized_cmdline:

            return True

        return False

    # --------------------------------------------------------
    # apt.systemd.daily.
    #
    # This is an actual APT maintenance script and may run
    # package index updates or package operations.
    # --------------------------------------------------------

    if normalized_name == "apt.systemd.daily":

        return True

    return False


def find_active_package_manager_processes():

    proc_dir = Path(
        "/proc"
    )

    active_processes = []

    current_pid = os.getpid()

    try:

        process_entries = list(
            proc_dir.iterdir()
        )

    except OSError as exc:

        raise RuntimeError(
            f"Cannot inspect running processes: {exc}"
        ) from exc

    for process_dir in process_entries:

        if not process_dir.name.isdigit():
            continue

        pid = int(
            process_dir.name
        )

        if pid == current_pid:
            continue

        process_name, cmdline = (
            read_process_information(
                process_dir
            )
        )

        if not process_name:
            continue

        if not is_real_package_operation(
            process_name,
            cmdline or "",
        ):

            continue

        active_processes.append(
            {
                "pid": pid,
                "name": process_name,
                "cmdline": cmdline or process_name,
            }
        )

    return active_processes


# ============================================================
# APT/DPKG LOCK DETECTION
# ============================================================

def find_locked_package_files():

    fuser_path = shutil.which(
        "fuser"
    )

    if fuser_path is None:

        logger.warning(
            "[WARNING] fuser is not installed. "
            "APT/DPKG lock-holder verification is unavailable."
        )

        return []

    locked_files = []

    for lock_file in PACKAGE_LOCK_FILES:

        if not lock_file.exists():
            continue

        try:

            result = subprocess.run(
                [
                    fuser_path,
                    "-s",
                    str(lock_file),
                ],
                cwd="/",
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )

        except subprocess.TimeoutExpired:

            raise RuntimeError(
                f"Timeout while checking package lock: "
                f"{lock_file}"
            )

        except OSError as exc:

            raise RuntimeError(
                f"Cannot inspect package lock "
                f"{lock_file}: {exc}"
            ) from exc

        if result.returncode == 0:

            locked_files.append(
                str(lock_file)
            )

        elif result.returncode not in (1,):

            raise RuntimeError(
                f"fuser returned unexpected exit code "
                f"{result.returncode} while checking "
                f"{lock_file}."
            )

    return locked_files


# ============================================================
# PACKAGE MANAGER IDLE CHECK
# ============================================================

def wait_for_cloud_init():

    if shutil.which("cloud-init") is None:
        return

    logger.info(
        "Waiting until the first start of the server (cloud-init) is finished."
    )

    try:

        # The result does not matter here, only that it is over.
        subprocess.run(
            ["cloud-init", "status", "--wait"],
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=CLOUD_INIT_TIMEOUT,
            check=False,
        )

    except (OSError, subprocess.TimeoutExpired) as exc:

        logger.warning(
            "[WARNING] cloud-init did not finish in time: %s",
            exc,
        )


def wait_for_package_manager():
    """
    Wait until other package operations are over.

    Returns the processes and lock files that are still busy when the time
    runs out; both are empty when the package manager is free.
    """

    deadline = time.monotonic() + PACKAGE_MANAGER_WAIT_SECONDS
    last_report = None

    while True:

        active_processes = find_active_package_manager_processes()
        locked_files = find_locked_package_files()

        if not active_processes and not locked_files:
            return [], []

        now = time.monotonic()

        if now >= deadline:
            return active_processes, locked_files

        # Also shows in the console of the program that work goes on.
        if last_report is None or now - last_report >= 60:

            logger.info(
                "The server is installing its own updates. Waiting "
                "(up to %d more minutes)...",
                int((deadline - now) // 60) + 1,
            )

            last_report = now

        time.sleep(PACKAGE_MANAGER_POLL_SECONDS)


def check_package_manager_idle():

    logger.info("=" * 60)
    logger.info("CHECKING ACTIVE APT/DPKG OPERATIONS")
    logger.info("=" * 60)

    wait_for_cloud_init()

    active_processes, locked_files = wait_for_package_manager()

    if active_processes:

        for process in active_processes:

            logger.error(
                "Active package-manager operation: "
                "PID=%s NAME=%s COMMAND=%s",
                process["pid"],
                process["name"],
                process["cmdline"],
            )

        raise RuntimeError(
            "An actual APT/DPKG operation is running. "
            "Verification has been stopped."
        )

    logger.info(
        "[PASS] No active APT/DPKG installation processes detected."
    )

    # --------------------------------------------------------
    # Check real lock holders.
    #
    # packagekitd and aptd are not automatically treated as
    # active operations. If they actually hold an APT/DPKG
    # lock, fuser detects that.
    # --------------------------------------------------------

    if locked_files:

        for lock_file in locked_files:

            logger.error(
                "APT/DPKG lock is currently held: %s",
                lock_file,
            )

        raise RuntimeError(
            "APT/DPKG lock is held by another process. "
            "Verification has been stopped."
        )

    logger.info(
        "[PASS] No active APT/DPKG locks detected."
    )

    logger.info(
        "[PASS] Package manager is available."
    )


# ============================================================
# APT UPDATE
# ============================================================

def repair_interrupted_installation():

    # A connection or power loss may have left packages half configured;
    # apt refuses to work until this is finished. Does nothing otherwise.
    run_command(
        [
            "dpkg",
            "--force-confdef",
            "--force-confold",
            "--configure",
            "-a",
        ],
        env={"DEBIAN_FRONTEND": "noninteractive"},
    )


def update_package_indexes():

    logger.info("=" * 60)
    logger.info("UPDATING APT PACKAGE INDEXES")
    logger.info("=" * 60)

    # DPkg::Lock::Timeout does not cover the lock of the package lists.
    for attempt in range(1, 6):

        result = run_command(
            [
                "apt-get",
                *APT_LOCK_OPTIONS,
                "update",
            ],
            check=attempt == 5,
        )

        if result.returncode == 0:
            break

        logger.warning(
            "Package indexes could not be updated, trying again "
            "in 30 seconds (attempt %d of 5).",
            attempt,
        )

        time.sleep(30)

    logger.info(
        "APT package indexes updated successfully."
    )


# ============================================================
# CHECK AVAILABLE UPDATES
# ============================================================

def check_available_updates():

    logger.info("=" * 60)
    logger.info("CHECKING AVAILABLE UBUNTU UPDATES")
    logger.info("=" * 60)

    result = run_command([
        "apt-get",
        "-s",
        "upgrade",
    ])

    return result.stdout or ""


# ============================================================
# INSTALL UBUNTU UPDATES
# ============================================================

def install_updates():

    logger.info("=" * 60)
    logger.info("INSTALLING UBUNTU UPDATES")
    logger.info("=" * 60)

    environment = {
        "DEBIAN_FRONTEND": "noninteractive",
    }

    run_command(
        [
            "apt-get",
            *APT_LOCK_OPTIONS,
            *DPKG_CONFFILE_OPTIONS,
            "upgrade",
            "-y",
        ],
        timeout=COMMAND_TIMEOUT,
        env=environment,
    )

    logger.info(
        "Ubuntu package updates installed successfully."
    )


# ============================================================
# PACKAGE MANAGER AUDIT
# ============================================================

def verify_dpkg_audit():

    logger.info("=" * 60)
    logger.info("CHECKING DPKG DATABASE")
    logger.info("=" * 60)

    result = run_command(
        [
            "dpkg",
            "--audit",
        ],
        timeout=DPKG_AUDIT_TIMEOUT,
        check=False,
    )

    if result.returncode != 0:

        raise RuntimeError(
            f"dpkg --audit failed with exit code "
            f"{result.returncode}."
        )

    output = (
        result.stdout or ""
    ).strip()

    if output:

        logger.error(
            "[FAIL] DPKG reports incomplete or inconsistent packages."
        )

        raise RuntimeError(
            "DPKG audit reported problems. "
            "Review the output above."
        )

    logger.info(
        "[PASS] DPKG database audit completed without problems."
    )


def verify_apt_consistency():

    logger.info("=" * 60)
    logger.info("CHECKING APT PACKAGE CONSISTENCY")
    logger.info("=" * 60)

    result = run_command(
        [
            "apt-get",
            "check",
        ],
        timeout=VERIFY_COMMAND_TIMEOUT,
        check=False,
    )

    if result.returncode != 0:

        raise RuntimeError(
            f"apt-get check failed with exit code "
            f"{result.returncode}."
        )

    logger.info(
        "[PASS] APT package consistency check completed."
    )


# ============================================================
# AVAILABLE UPDATE ANALYSIS
# ============================================================

def analyze_available_updates(output):

    logger.info("=" * 60)
    logger.info("ANALYZING AVAILABLE UPDATES")
    logger.info("=" * 60)

    summary = {
        "upgraded": 0,
        "newly_installed": 0,
        "to_remove": 0,
        "not_upgraded": 0,
        "held_back": [],
    }

    summary_pattern = re.compile(
        r"(\d+)\s+upgraded,\s*"
        r"(\d+)\s+newly installed,\s*"
        r"(\d+)\s+to remove\s+and\s*"
        r"(\d+)\s+not upgraded"
    )

    for line in output.splitlines():

        match = summary_pattern.search(
            line
        )

        if match:

            summary["upgraded"] = int(
                match.group(1)
            )

            summary["newly_installed"] = int(
                match.group(2)
            )

            summary["to_remove"] = int(
                match.group(3)
            )

            summary["not_upgraded"] = int(
                match.group(4)
            )

    collecting_held_back = False

    for line in output.splitlines():

        stripped = line.strip()

        if (
            "kept back" in stripped.lower()
            or "held back" in stripped.lower()
        ):

            collecting_held_back = True
            continue

        if collecting_held_back:

            if not stripped:

                collecting_held_back = False
                continue

            if stripped.startswith(
                (
                    "The following",
                    "Calculating",
                    "Reading",
                    "Building",
                    "Done",
                )
            ):

                collecting_held_back = False
                continue

            summary["held_back"].extend(
                stripped.split()
            )

    logger.info(
        "Packages to upgrade: %s",
        summary["upgraded"],
    )

    logger.info(
        "New packages: %s",
        summary["newly_installed"],
    )

    logger.info(
        "Packages to remove (simulation): %s",
        summary["to_remove"],
    )

    logger.info(
        "Packages not upgraded: %s",
        summary["not_upgraded"],
    )

    if summary["held_back"]:

        logger.warning(
            "Some packages are being kept back:"
        )

        for package in summary["held_back"]:

            logger.warning(
                "Held-back package: %s",
                package,
            )

    if summary["not_upgraded"] > 0:

        logger.warning(
            "%s package(s) are not upgraded.",
            summary["not_upgraded"],
        )

    if summary["upgraded"] > 0:

        logger.warning(
            "%s package(s) have available upgrades.",
            summary["upgraded"],
        )

    if summary["to_remove"] > 0:

        logger.warning(
            "APT simulation reports %s package removal(s). "
            "No packages have been removed by verification.",
            summary["to_remove"],
        )

    if (
        summary["upgraded"] == 0
        and summary["newly_installed"] == 0
        and summary["not_upgraded"] == 0
    ):

        logger.info(
            "[PASS] No pending package updates detected."
        )

    return summary


# ============================================================
# CHECK REBOOT REQUIREMENT
# ============================================================

def check_reboot_requirement():

    reboot_marker = Path(
        "/var/run/reboot-required"
    )

    logger.info("=" * 60)
    logger.info("CHECKING REBOOT REQUIREMENT")
    logger.info("=" * 60)

    if reboot_marker.exists():

        logger.warning(
            "[WARNING] A system reboot is required."
        )

        packages_file = Path(
            "/var/run/reboot-required.pkgs"
        )

        if packages_file.is_file():

            try:

                packages = packages_file.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).splitlines()

                for package in packages:

                    package = package.strip()

                    if package:

                        logger.warning(
                            "Package requiring reboot: %s",
                            package,
                        )

            except OSError as exc:

                logger.warning(
                    "Cannot read reboot package list: %s",
                    exc,
                )

        logger.warning(
            "Automatic reboot is disabled."
        )

        return True

    logger.info(
        "[PASS] System reboot is not required."
    )

    return False


# ============================================================
# READ-ONLY VERIFICATION
# ============================================================

def verify_updates():

    logger.info("=" * 60)
    logger.info("SERVERGUARD - UBUNTU UPDATES VERIFICATION")
    logger.info("Version: %s", VERSION)
    logger.info("MODE: READ-ONLY")
    logger.info("=" * 60)

    logger.info(
        "No package installation or system modification "
        "will be performed."
    )

    # 1. Root privileges

    check_root()

    # 2. Ubuntu version

    check_ubuntu()

    # 3. Required commands

    check_dependencies()

    # 4. Check active package operations and locks

    check_package_manager_idle()

    # 5. Check DPKG database

    verify_dpkg_audit()

    # 6. Check APT consistency

    verify_apt_consistency()

    # 7. Simulate available updates

    output = run_command(
        [
            "apt-get",
            "-s",
            "upgrade",
        ],
        timeout=VERIFY_COMMAND_TIMEOUT,
    ).stdout or ""

    update_summary = analyze_available_updates(
        output
    )

    # 8. Check reboot requirement

    reboot_required = check_reboot_requirement()

    # 9. Final result

    logger.info("=" * 60)
    logger.info("UBUNTU UPDATES VERIFICATION SUMMARY")
    logger.info("=" * 60)

    logger.info(
        "DPKG audit: PASS"
    )

    logger.info(
        "APT consistency: PASS"
    )

    logger.info(
        "APT/DPKG operations: PASS"
    )

    logger.info(
        "APT/DPKG locks: PASS"
    )

    logger.info(
        "Available upgrades: %s",
        update_summary["upgraded"],
    )

    logger.info(
        "Packages not upgraded: %s",
        update_summary["not_upgraded"],
    )

    logger.info(
        "Reboot required: %s",
        "YES" if reboot_required else "NO",
    )

    warning_count = 0

    if update_summary["upgraded"] > 0:
        warning_count += 1

    if update_summary["not_upgraded"] > 0:
        warning_count += 1

    if update_summary["to_remove"] > 0:
        warning_count += 1

    if reboot_required:
        warning_count += 1

    logger.info("=" * 60)

    if warning_count:

        logger.warning(
            "VERIFICATION PASSED WITH %s WARNING(S).",
            warning_count,
        )

        logger.warning(
            "The package manager is healthy, but "
            "some updates or a reboot may be pending."
        )

    else:

        logger.info(
            "VERIFICATION PASSED WITHOUT WARNINGS."
        )

    logger.info(
        "UBUNTU UPDATES VERIFICATION COMPLETED."
    )

    logger.info(
        "No packages were installed, removed or modified."
    )

    logger.info(
        "Exit code: 0"
    )

    logger.info("=" * 60)

    return 0


# ============================================================
# ARGUMENTS
# ============================================================

def parse_arguments():

    parser = argparse.ArgumentParser(
        description=(
            "ServerGuard Central - Ubuntu System Updates"
        )
    )

    modes = parser.add_mutually_exclusive_group(
        required=True
    )

    modes.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Refresh APT indexes and check available "
            "updates without installing."
        ),
    )

    modes.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Refresh APT indexes and install available "
            "Ubuntu updates."
        ),
    )

    modes.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Perform read-only verification of the "
            "Ubuntu package manager."
        ),
    )

    return parser.parse_args()


# ============================================================
# MAIN
# ============================================================

def main():

    try:

        options = parse_arguments()

        setup_logging()

        logger.info("=" * 60)
        logger.info(
            "SERVERGUARD - UBUNTU SYSTEM UPDATES"
        )
        logger.info(
            "Version: %s",
            VERSION,
        )
        logger.info("=" * 60)

        # ----------------------------------------------------
        # VERIFY MODE
        # ----------------------------------------------------

        if options.verify:

            return verify_updates()

        # ----------------------------------------------------
        # BASIC CHECKS FOR DRY-RUN / APPLY
        # ----------------------------------------------------

        if options.apply:

            logger.info(
                "MODE: APPLY"
            )

        else:

            logger.info(
                "MODE: DRY RUN"
            )

        check_root()
        check_ubuntu()
        check_dependencies()

        # ----------------------------------------------------
        # CHECK FOR OTHER PACKAGE OPERATIONS
        # ----------------------------------------------------

        check_package_manager_idle()

        # ----------------------------------------------------
        # UPDATE APT INDEXES
        # ----------------------------------------------------

        if options.apply:
            repair_interrupted_installation()

        update_package_indexes()

        # ----------------------------------------------------
        # CHECK AVAILABLE UPDATES
        # ----------------------------------------------------

        check_available_updates()

        # ----------------------------------------------------
        # DRY-RUN MODE
        # ----------------------------------------------------

        if options.dry_run:

            logger.info("=" * 60)
            logger.info(
                "DRY RUN COMPLETED"
            )
            logger.info(
                "No packages were installed."
            )
            logger.info("=" * 60)

            return 0

        # ----------------------------------------------------
        # APPLY MODE
        # ----------------------------------------------------

        install_updates()

        # ----------------------------------------------------
        # CHECK PACKAGE MANAGER
        # ----------------------------------------------------

        run_command([
            "apt-get",
            "check",
        ])

        # ----------------------------------------------------
        # CHECK REBOOT REQUIREMENT
        # ----------------------------------------------------

        check_reboot_requirement()

        # ----------------------------------------------------
        # FINISHED
        # ----------------------------------------------------

        logger.info("=" * 60)
        logger.info(
            "UBUNTU SYSTEM UPDATES COMPLETED SUCCESSFULLY"
        )
        logger.info("=" * 60)

        return 0

    except KeyboardInterrupt:

        logger.error(
            "Operation interrupted by user."
        )

        return 1

    except Exception as error:

        # The handlers belong to the root logger, see setup_logging().
        if logger.hasHandlers():

            logger.exception(
                "UBUNTU SYSTEM UPDATE FAILED."
            )

        else:

            print(
                f"ERROR: Ubuntu update failed: {error}",
                file=sys.stderr,
            )

        return 1


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    sys.exit(
        main()
    )
