#!/usr/bin/env python3
"""Automated ServerGuard Auth API + HTTPS/Nginx bootstrap for Ubuntu 24.04."""

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


ENV_FILE = Path("/etc/serverguard/database.env")
INSTALL_DIR = Path("/opt/serverguard/installer/fastapi")
STAGING_DIR = Path("/opt/serverguard/installer/fastapi_src")
VENV = INSTALL_DIR / ".venv"
VENV_PYTHON = VENV / "bin" / "python"
VENV_PIP = VENV / "bin" / "pip"
VENV_UVICORN = VENV / "bin" / "uvicorn"
API_SCRIPT = INSTALL_DIR / "auth_api.py"
SERVICE_NAME = "serverguard-auth-api.service"
SERVICE = Path("/etc/systemd/system") / SERVICE_NAME
SSL_DIR = Path("/etc/serverguard/ssl")
CERT = SSL_DIR / "serverguard.crt"
KEY = SSL_DIR / "serverguard.key"
NGINX_CONF = Path("/etc/nginx/sites-available/serverguard-auth-api")
NGINX_LINK = Path("/etc/nginx/sites-enabled/serverguard-auth-api")
HTTPS_CONFIG = Path("/etc/serverguard/https-config.json")

# Created by modules/user_setup.py. The API needs no root rights.
SERVICE_USER = "serverguard"
LOG_DIR = Path("/var/log/serverguard")

API_PORT = 8001
HTTPS_PORT = 8000

# Third-party packages required by auth_api.py and the modules it imports
# (network_monitor, infrastructure_api, viewer_api, admin_management_api,
# connection_map, notifications, security_keys).
# If one of those modules needs another library, add it here.
# Versions the API was tested with. Change them deliberately, not by chance
# on the day of the installation. They need Python 3.11 or newer, therefore
# SUPPORTED_UBUNTU_RELEASES in modules/updates_setup.py starts with 24.04.
PYTHON_PACKAGES = [
    "fastapi==0.168.3",
    "uvicorn==0.58.0",
    "psycopg[binary]==3.3.10",
    "argon2-cffi==25.1.0",
    "pydantic==2.14.4",
    "fido2==2.3.0",
]

IMPORT_CHECKS = {
    "fastapi": "import fastapi",
    "uvicorn": "import uvicorn",
    "psycopg": "import psycopg",
    "argon2": "import argon2",
    "pydantic": "import pydantic",
    "fido2": "import fido2.server",
}


class SetupError(RuntimeError):
    """Expected setup failure with an actionable message."""


def run(cmd, check=True):
    """Run a command and return its completed process with combined output."""
    cmd = [str(x) for x in cmd]
    process = subprocess.run(
        cmd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if check and process.returncode != 0:
        raise SetupError(
            f"Command failed ({process.returncode}): {' '.join(cmd)}\n"
            f"{process.stdout[-5000:]}"
        )
    return process


def run_apt(*arguments, attempts=5, pause=30):
    """Run apt-get without questions; wait for other package operations."""
    command = [
        "env", "DEBIAN_FRONTEND=noninteractive", "apt-get",
        "-o", "DPkg::Lock::Timeout=600",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        *arguments,
    ]
    for attempt in range(1, attempts + 1):
        result = run(command, check=attempt == attempts)
        if result.returncode == 0:
            return
        print(f"apt-get {arguments[0]} failed, trying again in {pause} seconds "
              f"(attempt {attempt} of {attempts}).", flush=True)
        time.sleep(pause)


def run_pip(*arguments, attempts=3, pause=15):
    """pip needs the internet: one lost connection must not stop the setup."""
    command = [VENV_PIP, "install", "--disable-pip-version-check", *arguments]
    for attempt in range(1, attempts + 1):
        result = run(command, check=attempt == attempts)
        if result.returncode == 0:
            return
        print(f"pip install failed, trying again in {pause} seconds "
              f"(attempt {attempt} of {attempts}).", flush=True)
        time.sleep(pause)


def service_logs(lines=100):
    """Recent journal lines of the Auth API service (last 5 minutes only,
    so output of earlier installer runs is not mixed in)."""
    return run(
        [
            "journalctl",
            "-u", "serverguard-auth-api",
            "--since", "5 minutes ago",
            "-n", str(lines),
            "--no-pager",
        ],
        check=False,
    ).stdout


def require_root():
    if os.geteuid() != 0:
        raise SetupError("Run this script as root.")


def resolve_staging_dir():
    """Find the uploaded FastAPI source tree."""
    candidates = [
        STAGING_DIR,
        Path(__file__).resolve().parent / "fastapi_src",
    ]
    checked = []
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate in checked:
            continue
        checked.append(candidate)
        if candidate.is_dir() and (candidate / "auth_api.py").is_file():
            return candidate

    paths = "\\n".join(f"  - {path}" for path in checked)
    raise SetupError(
        "FastAPI source staging directory was not found or does not contain "
        "auth_api.py. The application cannot be deployed. Checked:\\n"
        f"{paths}\\n"
        "Upload the complete FastAPI project to "
        "/opt/serverguard/installer/fastapi_src before running setup_https.py."
    )


def read_version(directory):
    """(1, 8, 0). Versions before 1.8.0 have no version.py."""
    path = directory / "version.py"
    match = path.is_file() and re.search(r'^VERSION = "(\d+)\.(\d+)\.(\d+)', path.read_text(encoding="utf-8"), re.MULTILINE)
    return tuple(map(int, match.groups())) if match else (0, 0, 0)


def install_updater():
    """From now on Central is updated with signed packages (central_updater)."""
    program = INSTALL_DIR / "central_updater" / "serverguard_central_updater.py"
    if not program.is_file():
        print("WARNING: the updater was not brought along. Central cannot be updated from the program.")
        return
    print(run(["python3", "-B", program, "install"]).stdout)


def deploy_application_sources():
    """Copy the complete staged project, preserving package directories."""
    source_dir = resolve_staging_dir()
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    present, offered = read_version(INSTALL_DIR), read_version(source_dir)
    if present > offered:
        raise SetupError(
            f"Central {'.'.join(map(str, present))} is installed here, this program brings {'.'.join(map(str, offered))}. "
            "Update the ServerGuard program on your computer first.")
    ignored = shutil.ignore_patterns(
        ".venv", "__pycache__", "*.pyc", "*.pyo",
        ".pytest_cache", ".mypy_cache", ".ruff_cache",
        ".git", ".env", "*.log",
    )

    print(f"Deploying complete FastAPI source tree: {source_dir}")
    try:
        shutil.copytree(
            source_dir,
            INSTALL_DIR,
            dirs_exist_ok=True,
            ignore=ignored,
            copy_function=shutil.copy2,
        )
    except Exception as error:
        raise SetupError(f"Failed to deploy FastAPI source files: {error}") from error

    if not (INSTALL_DIR / "auth_api.py").is_file():
        raise SetupError(
            f"Deployment did not produce the required file: {INSTALL_DIR / 'auth_api.py'}"
        )

    deployed_python_files = [
        path for path in INSTALL_DIR.rglob("*.py")
        if ".venv" not in path.parts and "__pycache__" not in path.parts
    ]
    print(
        f"FastAPI source deployment completed: "
        f"{len(deployed_python_files)} Python files are present."
    )


def read_env():
    values = {}
    if ENV_FILE.exists():
        for raw_line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def write_env(values):
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)

    existing = {}
    if ENV_FILE.exists():
        for raw_line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                existing[key.strip()] = value.strip()

    existing.update(values)
    lines = ["# ServerGuard Central configuration"]
    lines.extend(f"{key}={value}" for key, value in existing.items())
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    grant_to_service(ENV_FILE, 0o640)


def service_exists():
    try:
        pwd.getpwnam(SERVICE_USER)
        grp.getgrnam(SERVICE_USER)
        return True
    except KeyError:
        return False


def grant_to_service(path, mode):
    """Let the API read a file or directory that stays owned by root."""
    if service_exists():
        os.chown(path, 0, grp.getgrnam(SERVICE_USER).gr_gid)
        os.chmod(path, mode)
    else:
        os.chmod(path, mode & 0o700)


def prepare_service_user():
    """Give the API what it needs to run without root, and check it.

    Returns the user for the service. The private TLS key stays readable only
    by root: nginx uses it, the API does not.
    """
    if not service_exists():
        print(f"WARNING: user {SERVICE_USER} does not exist, the API will run as root. "
              "Run modules/user_setup.py and repeat this setup.")
        return "root"

    grant_to_service(ENV_FILE.parent, 0o750)
    grant_to_service(ENV_FILE, 0o640)
    SSL_DIR.mkdir(parents=True, exist_ok=True)
    grant_to_service(SSL_DIR, 0o750)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", str(LOG_DIR)])
    os.chmod(LOG_DIR, 0o750)
    for directory in (INSTALL_DIR, *INSTALL_DIR.parents):
        if directory != Path("/"):
            os.chmod(directory, directory.stat().st_mode | 0o055)
    run(["chmod", "-R", "a+rX,go-w", str(INSTALL_DIR)])

    check = (f"import sys; sys.path.insert(0, {str(INSTALL_DIR)!r}); sys.dont_write_bytecode = True; "
             "import auth_api; auth_api.get_database_connection().close()")
    result = run(["runuser", "-u", SERVICE_USER, "--", VENV_PYTHON, "-c", check], check=False)
    if result.returncode != 0:
        raise SetupError(f"The API cannot run as {SERVICE_USER}:\n{result.stdout[-4000:]}")
    print(f"The API will run as {SERVICE_USER}, without root rights.")
    return SERVICE_USER


def ensure_secret():
    values = read_env()
    secret = values.get("SERVERGUARD_AUTH_SECRET", "")

    if len(secret) < 32:
        values["SERVERGUARD_AUTH_SECRET"] = secrets.token_urlsafe(48)
        write_env(values)
        print("Generated authentication signing secret and saved securely.")
    else:
        print("Existing authentication secret preserved.")

    return values


def verify_db():
    """Verify PostgreSQL using the Python interpreter from the venv.

    Important: setup_https.py itself may be started by the system Python.
    Packages installed into .venv are therefore not importable by this
    process. The database check must explicitly run with .venv/bin/python.
    """
    if not VENV_PYTHON.is_file():
        raise SetupError(f"Virtual-environment Python is missing: {VENV_PYTHON}")

    check_code = r'''
import os
from pathlib import Path

import psycopg

config_file = Path("/etc/serverguard/database.env")
values = {}
for raw_line in config_file.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if line and not line.startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()

required = (
    "SERVERGUARD_DB_HOST",
    "SERVERGUARD_DB_PORT",
    "SERVERGUARD_DB_NAME",
    "SERVERGUARD_DB_USER",
    "SERVERGUARD_DB_PASSWORD",
)
missing = [key for key in required if not values.get(key)]
if missing:
    raise RuntimeError("Missing database settings: " + ", ".join(missing))

connection = psycopg.connect(
    host=values["SERVERGUARD_DB_HOST"],
    port=int(values["SERVERGUARD_DB_PORT"]),
    dbname=values["SERVERGUARD_DB_NAME"],
    user=values["SERVERGUARD_DB_USER"],
    password=values["SERVERGUARD_DB_PASSWORD"],
    sslmode=values.get("SERVERGUARD_DB_SSLMODE", "disable"),
    connect_timeout=5,
)
try:
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
        cursor.fetchone()
finally:
    connection.close()
'''

    result = run([VENV_PYTHON, "-c", check_code], check=False)
    if result.returncode != 0:
        raise SetupError(
            "PostgreSQL verification failed using the virtual environment.\n"
            f"{result.stdout[-5000:]}"
        )


def stop_old_service():
    """Stop a service left from a previous run.

    Without this, the old service keeps crash-looping while the virtual
    environment is deleted and rebuilt (status=203/EXEC, thousands of
    restarts) and its log output pollutes the diagnostics.
    """
    run(["systemctl", "stop", SERVICE_NAME], check=False)
    run(["systemctl", "reset-failed", SERVICE_NAME], check=False)


def install_packages():
    print("Installing system packages...")
    run_apt("update")
    run_apt("install", "-y", "nginx", "openssl", "python3-venv", "python3-pip")

    INSTALL_DIR.mkdir(parents=True, exist_ok=True)

    # Preserve a working virtual environment; do not delete it on upgrades.
    if VENV.exists() and not (VENV_PYTHON.is_file() and VENV_PIP.is_file()):
        backup = VENV.with_name(f".venv.backup.{int(time.time())}")
        print(f"Existing virtual environment is incomplete; preserving it at {backup}.")
        VENV.rename(backup)

    if not VENV.exists():
        print(f"Creating venv at {VENV}...")
        result = run(["python3", "-m", "venv", str(VENV)], check=False)
        if result.returncode != 0:
            raise SetupError(f"Virtual-environment creation failed:\\n{result.stdout}")

    for required_path in (VENV_PYTHON, VENV_PIP):
        if not required_path.is_file():
            raise SetupError(f"Virtual environment is incomplete; missing: {required_path}")

    print("Installing Python packages...")
    run_pip("--upgrade", "pip")
    run_pip(*PYTHON_PACKAGES)

    requirements_file = INSTALL_DIR / "requirements.txt"
    if requirements_file.is_file():
        print(f"Installing additional project dependencies from {requirements_file}...")
        run_pip("-r", str(requirements_file))

    failed = []
    for package_name, import_code in IMPORT_CHECKS.items():
        result = run([VENV_PYTHON, "-c", import_code], check=False)
        if result.returncode != 0:
            failed.append(f"{package_name}: {result.stdout.strip()}")

    if failed:
        package_list = run([VENV_PIP, "list"], check=False).stdout
        raise SetupError(
            "Python package verification failed:\\n"
            + "\\n".join(failed)
            + "\\n\\nInstalled packages:\\n"
            + package_list
        )

    print("Python packages installed and import verification passed.")


def verify_application_imports():
    """Import auth_api.py with the venv interpreter BEFORE starting systemd.

    auth_api.py imports several project modules and libraries. A missing
    file or package is reported here with a clear traceback instead of an
    endless systemd restart loop.
    """
    if not API_SCRIPT.is_file():
        raise SetupError(f"auth_api.py is missing: {API_SCRIPT}")

    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(INSTALL_DIR)!r})\n"
        "import auth_api\n"
    )
    result = run([VENV_PYTHON, "-c", code], check=False)
    if result.returncode != 0:
        files = sorted(
            str(path.relative_to(INSTALL_DIR))
            for path in INSTALL_DIR.rglob("*.py")
            if ".venv" not in path.parts and "__pycache__" not in path.parts
        )
        raise SetupError(
            "auth_api.py cannot be imported (missing project module or "
            "Python package).\n\n"
            f"{result.stdout[-4000:]}\n"
            f"Python files in {INSTALL_DIR}:\n"
            + "\n".join(files)
        )

    print("auth_api.py import check passed (all project modules found).")


def install_service():
    if not API_SCRIPT.is_file():
        raise SetupError(f"auth_api.py is missing: {API_SCRIPT}")
    if not VENV_UVICORN.is_file():
        raise SetupError(f"uvicorn is missing: {VENV_UVICORN}")

    user = prepare_service_user()
    service_text = f"""[Unit]
Description=ServerGuard Authentication API
After=network.target postgresql.service
Wants=postgresql.service
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
Type=simple
User={user}
Group={user}
WorkingDirectory={INSTALL_DIR}
EnvironmentFile={ENV_FILE}
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart={VENV_UVICORN} auth_api:app --host 127.0.0.1 --port {API_PORT} --log-level info
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
ReadWritePaths={LOG_DIR}
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

    SERVICE.write_text(service_text, encoding="utf-8")
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", SERVICE_NAME])

    result = run(["systemctl", "restart", SERVICE_NAME], check=False)
    if result.returncode != 0:
        raise SetupError(
            f"Auth API service restart failed:\n{result.stdout}\n\n"
            f"Journal logs:\n{service_logs()}"
        )

    time.sleep(3)
    status = run(["systemctl", "is-active", SERVICE_NAME], check=False)
    if status.returncode != 0 or status.stdout.strip() != "active":
        raise SetupError(
            f"Auth API service is not active: {status.stdout.strip()}\n\n"
            f"Journal logs:\n{service_logs()}"
        )

    print("Auth API systemd service started.")


def wait_api():
    print("Waiting for Auth API health check...")

    for _ in range(10):
        status = run(["systemctl", "is-active", SERVICE_NAME], check=False)
        if status.returncode == 0 and status.stdout.strip() == "active":
            break
        time.sleep(2)
    else:
        raise SetupError(
            f"Auth API service did not become active.\nJournal:\n{service_logs()}"
        )

    last_error = None
    for attempt in range(1, 31):
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{API_PORT}/health",
                timeout=5,
            ) as response:
                body = json.loads(response.read().decode("utf-8"))
                if response.status == 200 and body.get("success"):
                    print(f"Auth API health check passed (attempt {attempt}).")
                    return
        except Exception as error:
            last_error = error
        time.sleep(2)

    raise SetupError(
        f"Auth API health check failed after 60 seconds. Last error: {last_error}\n\n"
        f"Journal logs:\n{service_logs()}"
    )


def get_public_ip():
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            with urllib.request.urlopen(url, timeout=8) as response:
                ip = response.read().decode("utf-8").strip()
            socket.inet_aton(ip)
            return ip
        except Exception:
            pass
    raise SetupError("Cannot detect the public IPv4 address.")


def normalize_host(value):
    """Check an address given by the administrator: IPv4, IPv6 or a name."""
    host = value.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if len(host) > 253 or not re.fullmatch(
        r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", host
    ):
        raise SetupError(f"Invalid server address: {value!r}")
    return host.lower()


def choose_api_host(requested):
    """The address at which administrators and agents reach this Central.

    The address the administrator entered is known to work, also in a private
    network or behind NAT. A repeated setup without it keeps the configured
    one, because the clients already use it. Asking the internet is the last
    resort.
    """
    if requested:
        return normalize_host(requested)
    configured = urlsplit(read_env().get("SERVERGUARD_PUBLIC_API_URL", "")).hostname
    if configured:
        return normalize_host(configured)
    return get_public_ip()


def build_api_url(host):
    return f"https://[{host}]:{HTTPS_PORT}" if ":" in host else f"https://{host}:{HTTPS_PORT}"


def local_ips():
    addresses = {"127.0.0.1"}
    result = run(["hostname", "-I"], check=False)
    for address in result.stdout.split():
        try:
            socket.inet_aton(address)
            addresses.add(address)
        except OSError:
            pass
    return sorted(addresses)


def create_certificate(api_host):
    SSL_DIR.mkdir(parents=True, exist_ok=True)
    grant_to_service(SSL_DIR, 0o750)

    if CERT.exists() and KEY.exists():
        print("Existing HTTPS certificate and private key preserved.")
        return

    if CERT.exists() != KEY.exists():
        for path in (CERT, KEY):
            if path.exists():
                path.rename(path.with_suffix(path.suffix + ".broken-backup"))

    ips = set(local_ips())
    names = {"localhost"}
    try:
        ips.add(str(ipaddress.ip_address(api_host)))
    except ValueError:
        names.add(api_host)
    ips = sorted(ips)
    openssl_config = SSL_DIR / "openssl.cnf"
    alt_names = "\n".join(
        [f"IP.{index} = {address}" for index, address in enumerate(ips, start=1)]
        + [f"DNS.{index} = {name}" for index, name in enumerate(sorted(names), start=1)]
    )

    openssl_config.write_text(
        f"""[req]
default_bits=2048
prompt=no
default_md=sha256
distinguished_name=dn
x509_extensions=v3_req

[dn]
C=UA
O=ServerGuard
CN=ServerGuard Central API

[v3_req]
subjectAltName=@alt_names
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth

[alt_names]
{alt_names}
""",
        encoding="utf-8",
    )

    run([
        "openssl",
        "req",
        "-x509",
        "-nodes",
        "-days",
        "3650",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(KEY),
        "-out",
        str(CERT),
        "-config",
        str(openssl_config),
        "-extensions",
        "v3_req",
    ])

    os.chmod(KEY, 0o600)
    os.chmod(CERT, 0o644)
    print(f"Certificate created with SAN: {', '.join(ips + sorted(names))}")


def configure_nginx():
    # nginx refuses to start with an IPv6 address when the server has no IPv6.
    ipv6 = Path("/proc/net/if_inet6")
    listen_ipv6 = (
        f"\n    listen [::]:{HTTPS_PORT} ssl;"
        if ipv6.exists() and ipv6.read_text().strip() else ""
    )
    nginx_config = f"""# Slows down password guessing and floods; one address, short bursts allowed.
limit_req_zone $binary_remote_addr zone=serverguard_auth:10m rate=30r/m;
limit_req_zone $binary_remote_addr zone=serverguard_api:10m rate=50r/s;
limit_req_status 429;

server {{
    listen {HTTPS_PORT} ssl;{listen_ipv6}
    server_name _;

    ssl_certificate {CERT};
    ssl_certificate_key {KEY};
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 20M;

    proxy_http_version 1.1;
    proxy_set_header Host $host;
    # The address nginx sees. What the client claims is not passed on.
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 120s;

    location /api/v1/auth/ {{
        limit_req zone=serverguard_auth burst=20 nodelay;
        proxy_pass http://127.0.0.1:{API_PORT};
    }}

    location / {{
        limit_req zone=serverguard_api burst=100 nodelay;
        proxy_pass http://127.0.0.1:{API_PORT};
    }}
}}
"""

    NGINX_CONF.parent.mkdir(parents=True, exist_ok=True)
    NGINX_CONF.write_text(nginx_config, encoding="utf-8")
    NGINX_LINK.parent.mkdir(parents=True, exist_ok=True)

    if NGINX_LINK.is_symlink() or NGINX_LINK.exists():
        NGINX_LINK.unlink()
    NGINX_LINK.symlink_to(NGINX_CONF)

    run(["nginx", "-t"])
    run(["systemctl", "enable", "nginx"])
    run(["systemctl", "restart", "nginx"])
    print("Nginx configured and restarted.")


def configure_firewall():
    if shutil.which("ufw"):
        status = run(["ufw", "status"], check=False).stdout
        if "Status: active" in status:
            run(["ufw", "allow", f"{HTTPS_PORT}/tcp"])
            print(f"Firewall rule added for TCP {HTTPS_PORT}.")


def verify_https():
    context = ssl._create_unverified_context()
    url = f"https://127.0.0.1:{HTTPS_PORT}/health"
    last_error = None

    for _ in range(15):
        try:
            with urllib.request.urlopen(url, context=context, timeout=8) as response:
                body = json.loads(response.read().decode("utf-8"))
                if response.status == 200 and body.get("success"):
                    print("HTTPS health check passed.")
                    return body
        except Exception as error:
            last_error = error
        time.sleep(2)

    nginx_logs = run(["journalctl", "-u", "nginx", "-n", "50", "--no-pager"], check=False)
    raise SetupError(
        f"HTTPS health check failed on localhost. Last error: {last_error}\n\n"
        f"Nginx journal:\n{nginx_logs.stdout}"
    )


def certificate_fingerprint():
    certificate_der = ssl.PEM_cert_to_DER_cert(CERT.read_text(encoding="utf-8"))
    return hashlib.sha256(certificate_der).hexdigest().upper()


def save_config(api_host):
    fingerprint = certificate_fingerprint()
    api_base_url = build_api_url(api_host)
    config = {
        "https_enabled": True,
        "api_base_url": api_base_url,
        "api_host": api_host,
        "api_port": HTTPS_PORT,
        "certificate": str(CERT),
        "certificate_sha256": ":".join(
            fingerprint[index:index + 2]
            for index in range(0, len(fingerprint), 2)
        ),
    }

    HTTPS_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    HTTPS_CONFIG.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.chmod(HTTPS_CONFIG, 0o600)

    # auth_api.py needs these two settings to create administrator
    # invitations (get_public_api_url / get_tls_pin). Without them the
    # "Create administrator" request fails with "Server is not configured
    # for invitations." The API reads database.env on every request, so no
    # service restart is required.
    write_env({
        "SERVERGUARD_PUBLIC_API_URL": api_base_url,
        "SERVERGUARD_TLS_CERT_FILE": str(CERT),
    })
    print("Invitation settings saved to database.env.")


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--api-host",
        help="address of this server as administrators and agents see it "
             "(default: the configured one, otherwise the public IPv4 address)",
    )
    return parser.parse_args()


def main():
    arguments = parse_arguments()
    require_root()
    # Before anything is changed: a wrong address must not stop a half-done setup.
    if arguments.api_host:
        normalize_host(arguments.api_host)
    print("=== ServerGuard automatic Auth API + HTTPS setup ===")

    values = ensure_secret()
    required_database_keys = (
        "SERVERGUARD_DB_HOST",
        "SERVERGUARD_DB_PORT",
        "SERVERGUARD_DB_NAME",
        "SERVERGUARD_DB_USER",
        "SERVERGUARD_DB_PASSWORD",
    )
    missing = [key for key in required_database_keys if not values.get(key)]
    if missing:
        raise SetupError(
            f"Missing database settings in {ENV_FILE}: {', '.join(missing)}"
        )

    # Deploy the complete source tree before installing/checking the API.
    # This includes project-local modules imported by auth_api.py.
    deploy_application_sources()

    # Install dependencies, then import psycopg through the venv interpreter.
    install_packages()
    verify_db()
    print("Database connection verified.")

    verify_application_imports()

    install_service()
    wait_api()

    api_host = choose_api_host(arguments.api_host)
    create_certificate(api_host)
    configure_nginx()
    configure_firewall()
    verify_https()
    save_config(api_host)
    install_updater()

    print("Setup completed successfully.")
    print(f"HTTPS API endpoint: {build_api_url(api_host)}")
    print(f"Local Auth API: http://127.0.0.1:{API_PORT}")
    print(f"Config file: {HTTPS_CONFIG}")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\nHTTPS/SSL SETUP FAILED:\n{error}", file=sys.stderr)
        sys.exit(1)