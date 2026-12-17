
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
ServerGuard Central - System Diagnostics

Version: 1.0.0

Purpose:
    Check Ubuntu, hardware resources, network interfaces,
    running services, ports and existing ServerGuard installation.

IMPORTANT:
    This module performs diagnostics only.
    It does not install, remove or modify system components.
"""

import os
import sys
import json
import time
import socket
import logging
import platform
import subprocess

from pathlib import Path
from datetime import datetime, timezone


# ============================================================
# CONFIGURATION
# ============================================================

MODULE_NAME = "System Check"
MODULE_VERSION = "1.0.0"

REPORT_DIR = Path("/var/log/serverguard-central")
REPORT_FILE = REPORT_DIR / "system_check.json"

SERVERGUARD_DIRS = [
    Path("/opt/serverguard-central"),
    Path("/etc/serverguard-central"),
    Path("/var/lib/serverguard-central"),
]

REQUIRED_SERVICES = {
    "WireGuard": "wg-quick@wg0",
    "PostgreSQL": "postgresql",
    "ServerGuard Central": "serverguard-central",
}

CHECK_PORTS = {
    "PostgreSQL": ("127.0.0.1", 5432),
    "ServerGuard Central API": ("127.0.0.1", 8000),
}

logger = logging.getLogger(__name__)


# ============================================================
# RESULT MANAGEMENT
# ============================================================

class DiagnosticReport:

    def __init__(self):

        self.data = {
            "module": MODULE_NAME,
            "version": MODULE_VERSION,
            "checked_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "hostname": socket.gethostname(),

            "system": {},
            "hardware": {},
            "storage": {},
            "network": {},
            "services": {},
            "ports": {},
            "serverguard": {},

            "summary": {
                "passed": 0,
                "warnings": 0,
                "failed": 0,
                "status": "running"
            }
        }

    def add_result(self, section, name, status, value):

        self.data[section][name] = {
            "status": status,
            "value": value
        }

        if status == "passed":
            self.data["summary"]["passed"] += 1

        elif status == "warning":
            self.data["summary"]["warnings"] += 1

        elif status == "failed":
            self.data["summary"]["failed"] += 1

        log_method = {
            "passed": logger.info,
            "warning": logger.warning,
            "failed": logger.error
        }.get(status, logger.info)

        log_method(
            "[%s] %s: %s",
            status.upper(),
            name,
            value
        )

    def finish(self):

        if self.data["summary"]["failed"] > 0:
            status = "failed"

        elif self.data["summary"]["warnings"] > 0:
            status = "warning"

        else:
            status = "passed"

        self.data["summary"]["status"] = status

        return self.data

    def save(self):

        try:

            REPORT_DIR.mkdir(
                parents=True,
                exist_ok=True
            )

            REPORT_FILE.write_text(
                json.dumps(
                    self.data,
                    indent=4,
                    ensure_ascii=False
                ),
                encoding="utf-8"
            )

            logger.info(
                "Diagnostic report saved: %s",
                REPORT_FILE
            )

        except OSError:

            logger.exception(
                "Unable to save diagnostic report."
            )


# ============================================================
# COMMAND EXECUTION
# ============================================================

def execute_command(command, timeout=10):

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        return {
            "success": result.returncode == 0,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "returncode": result.returncode
        }

    except FileNotFoundError:

        return {
            "success": False,
            "stdout": "",
            "stderr": "Command not found.",
            "returncode": -1
        }

    except subprocess.TimeoutExpired:

        return {
            "success": False,
            "stdout": "",
            "stderr": "Command timed out.",
            "returncode": -1
        }


# ============================================================
# OPERATING SYSTEM
# ============================================================

def check_operating_system(report):

    os_release = Path("/etc/os-release")

    if not os_release.exists():

        report.add_result(
            "system",
            "Operating System",
            "failed",
            "File /etc/os-release not found."
        )

        return

    release = {}

    for line in os_release.read_text(
        encoding="utf-8"
    ).splitlines():

        if "=" in line:

            key, value = line.split("=", 1)

            release[key] = value.strip().strip('"')

    distribution = release.get("NAME", "Unknown")
    version = release.get("VERSION_ID", "Unknown")
    codename = release.get("VERSION_CODENAME", "Unknown")

    supported = (
        "Ubuntu" in distribution
        and version.split(".")[0] == "22"
        or (
            "Ubuntu" in distribution
            and version.split(".")[0] in ("24", "26")
        )
    )

    report.add_result(
        "system",
        "Operating System",
        "passed" if supported else "warning",
        {
            "distribution": distribution,
            "version": version,
            "codename": codename
        }
    )

    kernel = platform.release()

    report.add_result(
        "system",
        "Kernel",
        "passed",
        kernel
    )

    report.add_result(
        "system",
        "Architecture",
        "passed",
        platform.machine()
    )

    report.add_result(
        "system",
        "Python",
        "passed" if sys.version_info >= (3, 10) else "failed",
        platform.python_version()
    )


# ============================================================
# HARDWARE
# ============================================================

def check_cpu(report):

    cpu_count = os.cpu_count() or 0

    model = "Unknown"

    cpu_info = Path("/proc/cpuinfo")

    if cpu_info.exists():

        for line in cpu_info.read_text(
            encoding="utf-8",
            errors="ignore"
        ).splitlines():

            if line.lower().startswith("model name"):

                model = line.split(":", 1)[-1].strip()
                break

    report.add_result(
        "hardware",
        "CPU",
        "passed" if cpu_count > 0 else "warning",
        {
            "model": model,
            "logical_processors": cpu_count
        }
    )


def check_memory(report):

    memory_file = Path("/proc/meminfo")

    if not memory_file.exists():

        report.add_result(
            "hardware",
            "RAM",
            "warning",
            "Unable to read /proc/meminfo."
        )

        return

    values = {}

    for line in memory_file.read_text(
        encoding="utf-8"
    ).splitlines():

        if ":" in line:

            key, value = line.split(":", 1)

            try:
                values[key] = int(value.strip().split()[0])
            except (ValueError, IndexError):
                continue

    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", 0)

    total_gb = round(total / 1024 / 1024, 2)
    available_gb = round(available / 1024 / 1024, 2)

    status = "passed" if total >= 1024 * 1024 else "warning"

    report.add_result(
        "hardware",
        "RAM",
        status,
        {
            "total_gb": total_gb,
            "available_gb": available_gb
        }
    )


# ============================================================
# STORAGE
# ============================================================

def check_storage(report):

    paths = {
        "Root filesystem": "/",
        "Installation directory": "/opt",
        "Configuration directory": "/etc",
    }

    for name, path in paths.items():

        try:

            usage = os.statvfs(path)

            total = usage.f_blocks * usage.f_frsize
            free = usage.f_bavail * usage.f_frsize

            total_gb = round(total / 1024**3, 2)
            free_gb = round(free / 1024**3, 2)

            percent_free = (
                round(free / total * 100, 2)
                if total else 0
            )

            status = "passed" if free_gb >= 2 else "warning"

            report.add_result(
                "storage",
                name,
                status,
                {
                    "total_gb": total_gb,
                    "free_gb": free_gb,
                    "free_percent": percent_free
                }
            )

        except OSError as error:

            report.add_result(
                "storage",
                name,
                "warning",
                str(error)
            )


# ============================================================
# NETWORK
# ============================================================

def check_network_interfaces(report):

    result = execute_command([
        "ip",
        "-j",
        "address",
        "show"
    ])

    if not result["success"]:

        report.add_result(
            "network",
            "Network Interfaces",
            "warning",
            result["stderr"]
        )

        return

    try:

        interfaces = json.loads(result["stdout"])

        interface_data = []

        for interface in interfaces:

            addresses = []

            for address in interface.get("addr_info", []):

                addresses.append({
                    "family": address.get("family"),
                    "address": address.get("local"),
                    "prefix": address.get("prefixlen")
                })

            interface_data.append({
                "name": interface.get("ifname"),
                "state": interface.get("operstate"),
                "addresses": addresses
            })

        report.add_result(
            "network",
            "Network Interfaces",
            "passed" if interface_data else "warning",
            interface_data
        )

    except (json.JSONDecodeError, TypeError):

        report.add_result(
            "network",
            "Network Interfaces",
            "warning",
            "Unable to parse interface information."
        )


def check_default_route(report):

    result = execute_command([
        "ip",
        "route",
        "show",
        "default"
    ])

    report.add_result(
        "network",
        "Default Route",
        "passed" if result["stdout"] else "warning",
        result["stdout"] or result["stderr"]
    )


def check_internet(report):

    try:

        connection = socket.create_connection(
            ("1.1.1.1", 443),
            timeout=4
        )

        connection.close()

        report.add_result(
            "network",
            "Internet Connectivity",
            "passed",
            "External TCP connection successful."
        )

    except OSError as error:

        report.add_result(
            "network",
            "Internet Connectivity",
            "warning",
            str(error)
        )


# ============================================================
# VPN
# ============================================================

def check_wireguard(report):

    interface = Path("/sys/class/net/wg0")

    if not interface.exists():

        report.add_result(
            "services",
            "WireGuard Interface",
            "warning",
            "wg0 interface not found."
        )

        return

    result = execute_command([
        "wg",
        "show",
        "wg0"
    ])

    if result["success"]:

        report.add_result(
            "services",
            "WireGuard Interface",
            "passed",
            result["stdout"]
        )

    else:

        report.add_result(
            "services",
            "WireGuard Interface",
            "warning",
            result["stderr"]
        )


# ============================================================
# SYSTEM SERVICES
# ============================================================

def check_services(report):

    for name, service in REQUIRED_SERVICES.items():

        result = execute_command([
            "systemctl",
            "is-active",
            service
        ])

        active = (
            result["success"]
            and result["stdout"] == "active"
        )

        report.add_result(
            "services",
            name,
            "passed" if active else "warning",
            {
                "service": service,
                "state": result["stdout"] or "unknown"
            }
        )


# ============================================================
# PORTS
# ============================================================

def check_ports(report):

    for name, address in CHECK_PORTS.items():

        host, port = address

        try:

            connection = socket.create_connection(
                (host, port),
                timeout=3
            )

            connection.close()

            report.add_result(
                "ports",
                name,
                "passed",
                {
                    "host": host,
                    "port": port,
                    "reachable": True
                }
            )

        except OSError as error:

            report.add_result(
                "ports",
                name,
                "warning",
                {
                    "host": host,
                    "port": port,
                    "reachable": False,
                    "error": str(error)
                }
            )


# ============================================================
# EXISTING SERVERGUARD INSTALLATION
# ============================================================

def check_serverguard(report):

    for directory in SERVERGUARD_DIRS:

        exists = directory.exists()

        report.add_result(
            "serverguard",
            str(directory),
            "passed" if exists else "warning",
            {
                "exists": exists,
                "is_directory": (
                    directory.is_dir()
                    if exists else False
                )
            }
        )

    backend_file = Path(
        "/opt/serverguard-central/app.py"
    )

    report.add_result(
        "serverguard",
        "Backend Entry Point",
        "passed" if backend_file.exists() else "warning",
        str(backend_file)
    )


# ============================================================
# FIREWALL
# ============================================================

def check_firewall(report):

    result = execute_command([
        "ufw",
        "status"
    ])

    if not result["success"]:

        report.add_result(
            "services",
            "UFW Firewall",
            "warning",
            result["stderr"] or "Unable to check UFW."
        )

        return

    output = result["stdout"]

    if "Status: active" in output:

        status = "passed"

    elif "Status: inactive" in output:

        status = "warning"

    else:

        status = "warning"

    report.add_result(
        "services",
        "UFW Firewall",
        status,
        output
    )


# ============================================================
# DIAGNOSTIC EXECUTION
# ============================================================

def run(options=None):

    logger.info("=" * 60)
    logger.info("SERVERGUARD SYSTEM DIAGNOSTICS")
    logger.info("Version: %s", MODULE_VERSION)
    logger.info("=" * 60)

    report = DiagnosticReport()

    checks = [
        ("Operating System", check_operating_system),
        ("CPU", check_cpu),
        ("Memory", check_memory),
        ("Storage", check_storage),
        ("Network Interfaces", check_network_interfaces),
        ("Default Route", check_default_route),
        ("Internet", check_internet),
        ("WireGuard", check_wireguard),
        ("Services", check_services),
        ("Ports", check_ports),
        ("ServerGuard", check_serverguard),
        ("Firewall", check_firewall),
    ]

    for name, function in checks:

        logger.info("Checking: %s", name)

        try:

            function(report)

        except Exception:

            logger.exception(
                "Diagnostic check failed: %s",
                name
            )

            report.add_result(
                "system",
                name,
                "warning",
                "Unexpected diagnostic error. See installer log."
            )

    result = report.finish()

    report.save()

    logger.info("=" * 60)
    logger.info("SYSTEM DIAGNOSTICS FINISHED")
    logger.info(
        "Passed: %s",
        result["summary"]["passed"]
    )
    logger.info(
        "Warnings: %s",
        result["summary"]["warnings"]
    )
    logger.info(
        "Failed: %s",
        result["summary"]["failed"]
    )
    logger.info(
        "Status: %s",
        result["summary"]["status"].upper()
    )
    logger.info("=" * 60)

    # Diagnostics do not modify the server.
    # Warnings are reported but do not stop the installer.

    return True


# ============================================================
# STANDALONE EXECUTION
# ============================================================

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s"
    )

    if os.geteuid() != 0:

        print(
            "Please run this module with root privileges."
        )

        sys.exit(1)

    success = run()

    sys.exit(0 if success else 1)
