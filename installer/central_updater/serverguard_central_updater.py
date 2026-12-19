#!/usr/bin/env python3
"""Updates ServerGuard Central. Root, Ubuntu 24.04 or newer, no libraries.

    run                      carry out an approved update, or finish an interrupted one (systemd timer)
    install                  put this program and the fetch service in place, bring Central into the new layout
    status                   what is installed, what was done
    rollback                 return to the previous version of the program, if the database allows it
    restore --list
    restore --backup FILE    return to a saved database. What was written since then is lost
    allow-irreversible ID    agree to a migration that cannot be undone
    finish                   after a repair by hand: the present state is right
    selftest

An update is asked for in the desktop and approved as a protected operation. The
API itself cannot change its own files; this program notices the approved plan
in the database. What is installed is decided by signatures alone.

    /opt/serverguard/releases/<version>/{app,venv,modules}
    /opt/serverguard/current, previous        links to two of them
    /opt/serverguard/installer/fastapi        link to current/app: the former path goes on working

Steps: VERIFIED, UNPACKED, VENV_READY, CHECKED (API still works) - STOPPED,
MIGRATED, SWITCHED, STARTED, HEALTHY. Every step is noted before it begins.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "sg_trust").is_dir() else HERE.parent))
sys.dont_write_bytecode = True

from sg_trust import TrustError, archive, client as clients, release as releases, versions  # noqa: E402

VERSION = "1.0.0"

BASE = Path("/opt/serverguard")
RELEASES, CURRENT, PREVIOUS = BASE / "releases", BASE / "current", BASE / "previous"
APP = BASE / "installer/fastapi"  # known to the desktop, to certificate.py and to the service
SOURCE = BASE / "installer/fastapi_src"
HOME = Path("/opt/serverguard-updater")
CACHE = Path("/var/lib/serverguard-updates")
STATE = Path("/var/lib/serverguard-updater")
BACKUPS = Path("/var/backups/serverguard")
DATABASE_ENV = Path("/etc/serverguard/database.env")
UNITS = Path("/etc/systemd/system")
SERVICE = "serverguard-auth-api.service"
OLD_SERVICE = UNITS / "serverguard-api.service"  # made by install-serverguard.sh, another layout
FETCH_USER = "serverguard-updates"
API = "http://127.0.0.1:8001"
HTTPS = "https://127.0.0.1:8000"
HEALTH_SECONDS = 90
KEEP_BACKUPS, KEEP_BACKUP_DAYS = 5, 30
OWN_UNITS = ("serverguard-update-fetch.service", "serverguard-update-fetch.timer", "serverguard-update-fetch.path",
             "serverguard-central-updater.service", "serverguard-central-updater.timer")


def log(text: str) -> None:
    print(text, flush=True)


def run(*command, timeout: int = 900, check: bool = True, **options) -> subprocess.CompletedProcess:
    """No shell. The output belongs to the error message."""
    result = subprocess.run([str(part) for part in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace", timeout=timeout, **({"stdin": subprocess.DEVNULL} if "input" not in options else {}), **options)
    if check and result.returncode:
        raise TrustError("command_failed", f"{Path(str(command[0])).name} ended with {result.returncode}:\n{result.stdout[-1500:]}")
    return result


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    sync_directory(path.parent)


def link(path: Path, target: str) -> None:
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(target)
    os.replace(temporary, path)
    sync_directory(path.parent)


def linked(path: Path) -> Path | None:
    return path.resolve() if path.is_symlink() and path.resolve().is_dir() else None


def write_tree(target: Path, files: dict[str, bytes]) -> None:
    """The rights are decided here, not by the package."""
    shutil.rmtree(target, ignore_errors=True)
    os.umask(0o022)
    for name, data in files.items():
        place = target.joinpath(*name.split("/"))
        place.parent.mkdir(parents=True, exist_ok=True)
        with open(place, "xb") as output:
            output.write(data)
        os.chmod(place, 0o644)


class Journal:
    path = STATE / "journal.json"

    @classmethod
    def step(cls, name: str, **values) -> dict:
        journal = {**(read_json(cls.path) or {}), **values, "step": name}
        journal.setdefault("steps", []).append([name, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")])
        write(cls.path, json.dumps(journal).encode(), 0o600)
        log(name)
        return journal

    @classmethod
    def close(cls, result: str) -> None:
        journal = read_json(cls.path)
        if journal:
            write(STATE / "last.json", json.dumps({**journal, "result": result}).encode(), 0o600)
            cls.path.unlink()


@contextlib.contextmanager
def exclusive():
    import fcntl
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(STATE / "lock", "w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise TrustError("busy", "The updater is already at work.") from None
        yield


# ---------------------------------------------------------------------------
# Database: as postgres over the local socket, like migrate.py
# ---------------------------------------------------------------------------

def database_settings() -> dict[str, str]:
    values = {}
    for line in DATABASE_ENV.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.strip().partition("=")
        if separator and not key.startswith("#"):
            values[key.strip()] = value.strip()
    return values


def sql(statement: str, **values: str) -> str:
    """Values go to psql as variables and are quoted there (:'name')."""
    settings = database_settings()
    arguments = [part for name, value in values.items() for part in ("-v", f"{name}={value}")]
    return run("runuser", "-u", "postgres", "--", "psql", "-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1", "-p", settings["SERVERGUARD_DB_PORT"],
               "-d", settings["SERVERGUARD_DB_NAME"], *arguments, input=statement, cwd="/").stdout.strip()


def schema_version() -> str:
    return sql("SELECT version FROM schema_versions ORDER BY id DESC LIMIT 1")


def report(job: str | None, status: str, code: str = "", text: str = "") -> None:
    if job is None:
        return
    try:
        sql("SELECT sg_update_report_central(:'job'::uuid, :'status', NULLIF(:'code', ''), NULLIF(:'text', ''))", job=job, status=status, code=code, text=text[:1000])
    except (TrustError, OSError, subprocess.SubprocessError) as error:
        log(f"The state was not stored in the database: {error}")


# ---------------------------------------------------------------------------
# Releases
# ---------------------------------------------------------------------------

def open_manifest(channel: str) -> tuple[clients.TufClient, dict, dict]:
    root = next((path for path in (HERE / "sg_trust/root.json", HERE.parent / "sg_trust/root.json") if path.is_file()), None)
    if root is None:
        raise TrustError("not_configured", "This updater was built without root metadata.")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Its own memory of what it has seen: the one of the fetch service proves nothing here.
    client = clients.TufClient(STATE / "trust", clients.directory_source(CACHE / "repository"), root.read_bytes(), now)
    client.refresh()
    return client, *clients.load_manifest(client, "central", channel)


def system() -> tuple[str, str, str]:
    values = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        values[key] = value.strip('"')
    return values.get("ID", ""), values.get("VERSION_ID", ""), f"{sys.version_info.major}.{sys.version_info.minor}"


def load_release(release_id: str, channel: str) -> tuple[dict, dict[str, bytes]]:
    client, manifest, keys = open_manifest(channel)
    release = releases.find(manifest, release_id, keys)
    name, number, python = system()
    artifact = next((item for item in release["artifacts"] if item["os"] == name and number in item["os_versions"]
                     and item.get("python", python) == python), None)
    if artifact is None:
        raise TrustError("incompatible", f"{release_id} has no package for {name} {number} with Python {python}.")
    package = STATE / "package.zip"
    write(package, client.target(artifact["url"]), 0o600)
    try:
        return release, archive.contents(package, artifact, release_id)
    finally:
        package.unlink(missing_ok=True)


def installed_version() -> str:
    """Of the program. Versions before 1.8.0 have no version.py."""
    return version_of(linked(CURRENT))


def version_of(directory: Path | None) -> str:
    path = directory and directory / "app/version.py"
    match = path and path.is_file() and re.search(r'^VERSION = "([0-9A-Za-z.-]+)"$', path.read_text(encoding="utf-8"), re.MULTILINE)
    return match[1] if match else "1.7.0"


def floor() -> dict[str, str]:
    return read_json(STATE / "floor.json") or {}


def preflight(release: dict) -> None:
    """Everything that can be known before anything is touched."""
    present = installed_version()
    releases.check_requirements(release | {"requires": {name: value for name, value in release["requires"].items() if name in ("central", "updater")}},
                                {"central": present, "updater": VERSION})
    releases.check_upgrade(release["version"], present)
    if versions.parse(release["version"]) < versions.parse(floor().get("api", "0.0.0")):
        raise TrustError("downgrade", f"Version {floor()['api']} was already installed here.")
    database = schema_version()
    if database not in release["migration"]["schema_from"]:
        raise TrustError("incompatible", f"This release cannot update a database of version {database}.")
    size = int(sql("SELECT pg_database_size(current_database())"))
    package = sum(artifact["unpacked_size"] for artifact in release["artifacts"])
    needed = 4 * package + int(1.5 * size) + 1024 ** 3
    if shutil.disk_usage("/opt").free < needed:
        raise TrustError("disk_full", f"{needed // 1024 ** 2} MB are needed on the disk.")
    if run("systemctl", "is-active", SERVICE, check=False).stdout.strip() != "active" or health(None) is not None:
        raise TrustError("busy", "Central does not work properly at the moment. Repair it before the update.")
    run("nginx", "-t")
    if release["migration"]["class"] == "irreversible" and not (STATE / "allowed" / release["release_id"]).is_file():
        raise TrustError("consent_needed", "This migration cannot be undone. On Central run: "
                         f"sudo {HOME}/current/serverguard_central_updater.py allow-irreversible {release['release_id']}")


def service_group() -> None:
    """The API runs without root and only reads its files."""
    run("chown", "-R", "root:root", RELEASES)
    run("chmod", "-R", "a+rX,go-w", RELEASES)


def build_release(release: dict, files: dict[str, bytes]) -> Path:
    target = RELEASES / release["version"]
    if target == linked(CURRENT):
        raise TrustError("downgrade", "This version is already running.")
    write_tree(target, files)
    Journal.step("UNPACKED")
    wheels = target / "wheels"
    run(sys.executable, "-m", "venv", target / "venv")
    run(target / "venv/bin/python", "-m", "pip", "install", "--disable-pip-version-check", "--no-index", "--find-links", wheels,
        "--require-hashes", "--only-binary=:all:", "-r", target / "app/requirements.lock")
    shutil.rmtree(wheels)
    (target / "app/.venv").symlink_to("../venv")
    service_group()
    run("runuser", "-u", pwd.getpwnam("serverguard").pw_name, "--", target / "venv/bin/python", "-B", "-c",
        f"import sys; sys.path.insert(0, {str(target / 'app')!r}); import auth_api; auth_api.get_database_connection().close()", cwd="/")
    Journal.step("VENV_READY")
    run(target / "venv/bin/python", "-B", target / "app/migrate.py", "--check", cwd=target / "app")
    Journal.step("CHECKED")
    return target


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def request(url: str, token: str | None = None, body: dict | None = None) -> tuple[int, dict]:
    context = ssl._create_unverified_context() if url.startswith("https://127.0.0.1") else None  # its own certificate, its own computer
    headers = {"Content-Type": "application/json"} | ({"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=headers),
                                    timeout=10, context=context) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        error.close()
        return error.code, {}


def health(expected: dict[str, str] | None) -> str | None:
    """None when Central works, otherwise what is wrong."""
    try:
        status, answer = request(f"{API}/health")
        if status != 200 or not answer.get("success"):
            return f"/health answers {status}."
        if expected and {name: answer.get(name) for name in expected} != expected:
            return f"Another version answers: {answer.get('version')}, database {answer.get('database')}."
        if request(f"{HTTPS}/health")[0] != 200:
            return "nginx does not pass requests on."
        # Refused politely, not with an error of the program.
        for status in (request(f"{API}/api/v1/infrastructure/catalog")[0], request(f"{API}/api/v1/agents/heartbeat", "x" * 40, {})[0]):
            if status != 401:
                return f"A request without rights was answered with {status} instead of 401."
    except (OSError, ValueError) as error:
        return f"Central does not answer: {error}"
    return None


def wait_until_healthy(expected: dict[str, str] | None) -> str | None:
    end = time.monotonic() + HEALTH_SECONDS
    while (problem := health(expected)) and time.monotonic() < end:
        time.sleep(2)
    if problem is None:
        time.sleep(5)  # a program that dies after the first request is not healthy
        problem = health(expected)
    return problem


# ---------------------------------------------------------------------------
# The update
# ---------------------------------------------------------------------------

class RolledBack(Exception):
    pass


class RecoveryRequired(Exception):
    pass


def update(release: dict, files: dict[str, bytes], job: str | None) -> None:
    Journal.step("VERIFIED", job=job, version=release["version"], release_id=release["release_id"], migration=release["migration"],
                 old=linked(CURRENT).name, before=linked(PREVIOUS) and linked(PREVIOUS).name, database=schema_version())
    target = build_release(release, files)
    report(job, "INSTALLING")
    Journal.step("STOPPED")
    run("systemctl", "stop", SERVICE)
    save_configuration()
    backup = None
    if release["migration"]["class"] != "none":
        # One transaction. migrate.py saves the database first, with the API stopped nothing is missing in it.
        output = run(target / "venv/bin/python", "-B", target / "app/migrate.py", cwd=target / "app", timeout=6 * 3600, check=False)
        found = re.search(r"^Backup: (/\S+)$", output.stdout, re.MULTILINE)
        backup = found and found[1]
        if output.returncode:
            raise TrustError("migration_failed", output.stdout[-1500:])
        if schema_version() != release["migration"]["schema_to"]:
            raise TrustError("migration_failed", "The database has another version than expected after the migration.")
    Journal.step("MIGRATED", backup=backup)
    finish()


def finish() -> None:
    """From the changed database to the running program. Also after a restart of the server."""
    journal = read_json(Journal.path)
    target = RELEASES / journal["version"]
    Journal.step("SWITCHED")
    if journal["old"] != journal["version"]:
        link(PREVIOUS, f"releases/{journal['old']}")
    link(CURRENT, f"releases/{journal['version']}")
    link(APP, "../current/app")
    Journal.step("STARTED")
    run("systemctl", "start", SERVICE, check=False)
    run("systemctl", "start", "nginx", check=False)
    report(journal["job"], "CHECKING")
    problem = wait_until_healthy({"version": journal["version"], "database": journal["migration"]["schema_to"]})
    if problem is not None:
        go_back(journal, f"The new version does not work: {problem}")
    write(STATE / "floor.json", json.dumps({**floor(), "api": journal["version"]}).encode(), 0o600)
    Journal.step("HEALTHY")
    keep = {target, RELEASES / journal["old"]}
    for directory in RELEASES.iterdir():
        if directory not in keep:
            shutil.rmtree(directory, ignore_errors=True)
    clean_backups()


def go_back(journal: dict, problem: str) -> None:
    """Always ends with an exception."""
    log(problem)
    old, kind = RELEASES / journal["old"], journal["migration"]["class"]
    if kind == "irreversible":
        raise RecoveryRequired(f"{problem} The migration cannot be undone. Install a corrected version, or restore the backup {journal.get('backup')} "
                               f"with: sudo {HOME}/current/serverguard_central_updater.py restore --backup {journal.get('backup')}")
    Journal.step("ROLLING_BACK")
    run("systemctl", "stop", SERVICE, check=False)
    if kind == "reversible" and schema_version() == journal["migration"]["schema_to"]:
        target = RELEASES / journal["version"]
        result = run(target / "venv/bin/python", "-B", target / "app/migrate.py", "--rollback", cwd=target / "app", timeout=6 * 3600, check=False)
        if result.returncode:
            raise RecoveryRequired(f"{problem} The database could not be taken back: {result.stdout[-600:]}")
    link(CURRENT, f"releases/{old.name}")
    if journal.get("before"):
        link(PREVIOUS, f"releases/{journal['before']}")
    else:
        PREVIOUS.unlink(missing_ok=True)
    link(APP, "../current/app")
    run("systemctl", "reset-failed", SERVICE, check=False)
    run("systemctl", "start", SERVICE, check=False)
    back = wait_until_healthy(None)
    if back is not None:
        raise RecoveryRequired(f"{problem} The former version does not work either: {back}")
    if old.name != journal["version"]:
        shutil.rmtree(RELEASES / journal["version"], ignore_errors=True)
    raise RolledBack(problem)


def abandon(journal: dict, problem: str) -> None:
    """Something failed before the database was changed."""
    if journal["step"] == "STOPPED":
        run("systemctl", "start", SERVICE, check=False)
        back = wait_until_healthy(None)
        if back is not None:
            raise RecoveryRequired(f"{problem} The former version does not start again: {back}")
    if journal.get("old") != journal.get("version") and linked(CURRENT) != RELEASES / journal["version"]:
        shutil.rmtree(RELEASES / journal["version"], ignore_errors=True)


def recover() -> None:
    """The server was restarted, or this program was killed, in the middle."""
    journal = read_json(Journal.path)
    log(f"Finishing an interrupted update at step {journal['step']}.")
    if journal["step"] == "STOPPED" and journal["migration"]["class"] != "none" and schema_version() == journal["migration"]["schema_to"] \
            and journal["database"] != journal["migration"]["schema_to"]:
        Journal.step("MIGRATED")  # the transaction was still committed
        return finish()
    if journal["step"] in ("VERIFIED", "UNPACKED", "VENV_READY", "CHECKED", "STOPPED"):
        abandon(journal, "The update was interrupted.")
        raise TrustError("interrupted", "The server was restarted before the database was changed. The former version goes on working.")
    if journal["step"] == "ROLLING_BACK":
        go_back(journal, "The return to the former version was interrupted.")
    finish()


def save_configuration() -> None:
    """Secrets and the TLS key: readable for root only."""
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = BACKUPS / f"configuration_{datetime.now():%Y-%m-%d_%H-%M-%S}.tar"
    os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    run("tar", "--create", "--file", target, "--directory", "/etc", "serverguard")


def clean_backups() -> None:
    """The five newest of each kind and everything younger than 30 days stay."""
    for pattern in ("*.dump", "configuration_*.tar"):
        files = sorted(BACKUPS.glob(pattern), key=lambda path: path.stat().st_mtime, reverse=True)
        for path in files[KEEP_BACKUPS:]:
            if time.time() - path.stat().st_mtime > KEEP_BACKUP_DAYS * 24 * 3600:
                path.unlink()


def carry_out(action, job: str | None) -> int:
    """Runs the update and tells the database how it ended."""
    try:
        action()
        result, status, code, text = "SUCCEEDED", "SUCCEEDED", "", ""
    except RolledBack as error:
        result, status, code, text = "ROLLED_BACK", "ROLLED_BACK", "health_timeout", str(error)
    except RecoveryRequired as error:
        # The journal stays: nothing else is started until a person has decided.
        log(f"RECOVERY REQUIRED: {error}")
        Journal.step("RECOVERY_REQUIRED", problem=str(error))
        report(job, "RECOVERY_REQUIRED", "recovery_required", str(error))
        return 1
    except (TrustError, OSError, subprocess.SubprocessError, KeyError, ValueError) as error:
        result, status = "FAILED", "FAILED"
        code, text = (error.code, error.detail) if isinstance(error, TrustError) else ("internal", f"{type(error).__name__}: {error}")
        journal = read_json(Journal.path)
        if journal and journal["step"] in ("UNPACKED", "VERIFIED", "VENV_READY", "CHECKED", "STOPPED"):
            try:
                abandon(journal, text)
            except RecoveryRequired as worse:
                Journal.step("RECOVERY_REQUIRED", problem=str(worse))
                report(job, "RECOVERY_REQUIRED", "recovery_required", str(worse))
                return 1
    if code:
        log(f"{result} {code}: {text}")
    report(job, status, code, text)
    Journal.close(result)
    return 1 if code else 0


def run_once() -> int:
    with exclusive():
        journal = read_json(Journal.path)
        if journal:
            return 1 if journal["step"] == "RECOVERY_REQUIRED" else carry_out(recover, journal["job"])
        if versions.parse(schema_version()) < versions.parse("1.8.0"):
            return 0  # this database knows no plans
        claim = sql("SELECT sg_update_claim_central()")
        if not claim:
            return 0
        order = json.loads(claim)
        job = order["job_id"]
        if order["busy"]:
            log("Waiting: " + ", ".join(order["busy"]))
            sql("UPDATE update_jobs SET status = 'QUEUED', updated_at = NOW() WHERE public_id = :'job'::uuid", job=job)
            return 0

        def action() -> None:
            if len(order["release_ids"]) != 1:
                raise TrustError("manifest_invalid", "Exactly one release was expected.")
            release, files = load_release(order["release_ids"][0], order["channel"])
            if release["component"] == "updater":
                return install_updater(release["version"], files)
            preflight(release)
            update(release, files, job)
        return carry_out(action, job)


# ---------------------------------------------------------------------------
# This program itself
# ---------------------------------------------------------------------------

def install_updater(version: str, files: dict[str, bytes]) -> None:
    if versions.parse(version) < versions.parse(floor().get("updater", "0.0.0")):
        raise TrustError("downgrade", f"Version {floor()['updater']} was already installed here.")
    target = HOME / "versions" / version
    if target != HERE:
        write_tree(target, {**files, "VERSION": f"{version}\n".encode()})
    result = run(sys.executable, "-I", "-B", target / "serverguard_central_updater.py", "selftest", check=False)
    if result.returncode:
        shutil.rmtree(target, ignore_errors=True)
        raise TrustError("selftest_failed", result.stdout[-600:])
    old = linked(HOME / "current")
    if old and old != target:
        link(HOME / "previous", f"versions/{old.name}")
    link(HOME / "current", f"versions/{version}")
    for name in OWN_UNITS:
        write(UNITS / name, (target / name).read_bytes())
    run("systemctl", "daemon-reload")
    write(STATE / "floor.json", json.dumps({**floor(), "updater": version}).encode(), 0o600)
    for directory in (HOME / "versions").iterdir():
        if directory not in (target, old):
            shutil.rmtree(directory, ignore_errors=True)


def adopt() -> None:
    """Brings a Central installed by setup_https.py into the new layout. The files stay the same, their address too."""
    if APP.is_symlink():
        return
    if not (APP / "auth_api.py").is_file():
        raise TrustError("not_configured", f"Central was not found in {APP}.")
    match = re.search(r'^VERSION = "([0-9A-Za-z.-]+)"$', (APP / "version.py").read_text(encoding="utf-8"), re.MULTILINE) if (APP / "version.py").is_file() else None
    name = match[1] if match else "1.7.0"
    target = RELEASES / name
    target.mkdir(parents=True, exist_ok=True)
    run("systemctl", "stop", SERVICE)
    try:
        # The virtual environment stays inside: its programs contain the former path, which goes on working.
        os.rename(APP, target / "app")
        link(CURRENT, f"releases/{name}")
        link(APP, "../current/app")
    except OSError:
        if (target / "app").is_dir() and not APP.exists():
            os.rename(target / "app", APP)
        raise
    finally:
        run("systemctl", "start", SERVICE, check=False)
    log(f"Central {name} is now in {target}.")


def allow_requests() -> None:
    """The API may say "look for updates now" by creating one empty file."""
    write(UNITS / f"{SERVICE}.d/updates.conf", b"[Service]\nRuntimeDirectory=serverguard-api\nRuntimeDirectoryMode=0755\n")


def install() -> int:
    if OLD_SERVICE.is_file() and not (UNITS / SERVICE).is_file():
        sys.exit("This Central was installed by install-serverguard.sh. Install it anew with the desktop or setup_https.py first.")
    with exclusive():
        if read_json(Journal.path):
            sys.exit("An update is not finished.")
        try:
            pwd.getpwnam(FETCH_USER)
        except KeyError:
            run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", CACHE, "--shell", "/usr/sbin/nologin", FETCH_USER)
        files = {path.relative_to(HERE).as_posix(): path.read_bytes() for path in HERE.rglob("*")
                 if path.is_file() and "__pycache__" not in path.parts and path.name != "VERSION"}
        if not (HERE / "sg_trust").is_dir():
            files |= {f"sg_trust/{path.name}": path.read_bytes() for path in (HERE.parent / "sg_trust").iterdir()
                      if path.is_file() and path.name not in ("roles.py", "bundle.py")}
        present = linked(HOME / "current")
        if present is None or versions.parse(present.name) <= versions.parse(VERSION):
            install_updater(VERSION, {name: data if name.endswith(".json") else data.replace(b"\r\n", b"\n") for name, data in files.items()})
        allow_requests()
        run("systemctl", "daemon-reload")
        adopt()
        run("systemctl", "restart", SERVICE)
        problem = wait_until_healthy(None)
        run("systemctl", "enable", "--now", *[name for name in OWN_UNITS if not name.endswith(".service")])
        run("systemctl", "enable", "serverguard-central-updater.service", check=False)
    if problem:
        sys.exit(f"Central does not work: {problem}")
    log(f"Updater {VERSION} is in place.")
    return 0


# ---------------------------------------------------------------------------
# By hand
# ---------------------------------------------------------------------------

def rollback() -> int:
    with exclusive():
        old, target = linked(CURRENT), linked(PREVIOUS)
        if read_json(Journal.path):
            sys.exit("An update is not finished. See the command status.")
        if target is None:
            sys.exit("There is no previous version.")
        last = read_json(STATE / "last.json") or {}
        kind = last.get("migration", {}).get("class") if last.get("version") == old.name else None
        if kind not in ("none", "compatible"):
            sys.exit(f"The database was changed in a way the former version may not understand (class {kind}). Use the command restore.")
        run("systemctl", "stop", SERVICE)
        link(CURRENT, f"releases/{target.name}")
        link(PREVIOUS, f"releases/{old.name}")
        run("systemctl", "start", SERVICE, check=False)
        problem = wait_until_healthy(None)
        if problem:
            link(CURRENT, f"releases/{old.name}")
            link(PREVIOUS, f"releases/{target.name}")
            run("systemctl", "restart", SERVICE, check=False)
            sys.exit(f"The former version does not work: {problem}\nThe present one was started again.")
        write(STATE / "floor.json", json.dumps({**floor(), "api": version_of(target)}).encode(), 0o600)
    log(f"Central {target.name} is running.")
    return 0


def restore(path: Path | None) -> int:
    dumps = sorted(BACKUPS.glob("*.dump"), key=lambda item: item.stat().st_mtime, reverse=True)
    if path is None:
        for item in dumps:
            print(f"{datetime.fromtimestamp(item.stat().st_mtime):%Y-%m-%d %H:%M:%S}  {item.stat().st_size // 1024 ** 2:6} MB  {item}")
        return 0
    if path.resolve() not in [item.resolve() for item in dumps]:
        sys.exit(f"Choose a file of {BACKUPS}, see restore --list.")
    settings = database_settings()
    name, port = settings["SERVERGUARD_DB_NAME"], settings["SERVERGUARD_DB_PORT"]
    made = datetime.fromtimestamp(path.stat().st_mtime)
    print(f"Everything written to the database after {made:%Y-%m-%d %H:%M:%S} will be lost.")
    if input(f"Type {name} to restore it: ").strip() != name:
        sys.exit("Cancelled.")

    def postgres(*command, **options):
        return run("runuser", "-u", "postgres", "--", *command, cwd="/", timeout=6 * 3600, **options)

    with exclusive():
        run("systemctl", "stop", SERVICE)
        fresh, broken = f"{name}_restored", f"{name}_before_{datetime.now():%Y%m%d%H%M%S}"
        postgres("dropdb", "-p", port, "--if-exists", fresh)
        postgres("createdb", "-p", port, "-O", "serverguard_owner", fresh)
        # The file is readable for root only, so it is handed over as input.
        with open(path, "rb") as source:
            result = subprocess.run(["runuser", "-u", "postgres", "--", "pg_restore", "-p", port, "--exit-on-error", "-d", fresh], stdin=source, cwd="/",
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=6 * 3600)
        if result.returncode:
            postgres("dropdb", "-p", port, fresh)
            run("systemctl", "start", SERVICE, check=False)
            sys.exit("The backup could not be read, nothing was changed:\n" + result.stdout.decode("utf-8", "replace")[-1500:])
        # The present database is only renamed: it can be examined or brought back.
        statement = (f'ALTER DATABASE "{name}" RENAME TO "{broken}"; ALTER DATABASE "{fresh}" RENAME TO "{name}";')
        postgres("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-p", port, "-d", "postgres", "-c",
                 f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}'")
        for part in statement.split("; "):
            postgres("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-p", port, "-d", "postgres", "-c", part)
        postgres("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-p", port, "-d", name, "-c", "GRANT CONNECT ON DATABASE " + f'"{name}"' + " TO serverguard_app")
        database = schema_version()
        # The newest program that was made for this database.
        fitting = [item for item in (linked(CURRENT), linked(PREVIOUS)) if item and versions.parse(version_of(item)) >= versions.parse(database)
                   and newest_migration(item) == database]
        if fitting and fitting[0] != linked(CURRENT):
            old = linked(CURRENT)
            link(CURRENT, f"releases/{fitting[0].name}")
            link(PREVIOUS, f"releases/{old.name}")
        run("systemctl", "start", SERVICE, check=False)
        problem = wait_until_healthy(None)
        Journal.close("RESTORED")
    print(f"Database {database} restored. The former one is kept as {broken}.")
    if problem:
        sys.exit(f"Central does not work yet: {problem}")
    return 0


def newest_migration(directory: Path) -> str | None:
    """The database version a program expects, read without running it."""
    found = re.findall(r'\("([0-9.]+)", "migration_', (directory / "app/migrate.py").read_text(encoding="utf-8"))
    return found[-1] if found else None


def allow_irreversible(release_id: str) -> int:
    if not re.fullmatch(r"central-api-[0-9a-z.-]{1,64}", release_id):
        sys.exit("This is not a release of Central.")
    print("Before you agree: copy the newest backup to another computer and make sure that it can be read there.\n"
          f"{BACKUPS} is on the same disk as the database.")
    if input(f"Type {release_id} to agree: ").strip() != release_id:
        sys.exit("Cancelled.")
    write(STATE / "allowed" / release_id, b"")
    return 0


def finish_by_hand() -> int:
    with exclusive():
        problem = health(None)
        if problem:
            sys.exit(f"Central does not work: {problem}")
        Journal.close("FINISHED_BY_HAND")
    log("Done. Cancel the open plan in the desktop.")
    return 0


def status() -> int:
    print(json.dumps({"updater": VERSION, "central": installed_version(), "current": str(linked(CURRENT)), "previous": str(linked(PREVIOUS)),
                      "database": schema_version(), "health": health(None) or "ok", "journal": read_json(Journal.path), "last": read_json(STATE / "last.json"),
                      "fetched": {key: value for key, value in (read_json(CACHE / "catalog.json") or {}).items() if key != "manifests"}}, indent=2))
    return 0


def selftest() -> int:
    from sg_trust import ed25519
    public = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")  # RFC 8032, test 2
    signature = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    missing = [name for name in OWN_UNITS if not (HERE / name).is_file()]
    if missing or not ed25519.verify(public, signature, b"\x72") or ed25519.verify(public, signature, b"\x73"):
        print(f"Not usable here. Missing: {missing or 'nothing, but signatures cannot be checked'}")
        return 1
    print(f"Updater {VERSION} works.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "install", "status", "rollback", "finish", "selftest"):
        commands.add_parser(name)
    command = commands.add_parser("restore")
    choice = command.add_mutually_exclusive_group(required=True)
    choice.add_argument("--list", action="store_true")
    choice.add_argument("--backup", type=Path)
    commands.add_parser("allow-irreversible").add_argument("release_id")
    options = parser.parse_args()
    if options.command != "selftest" and os.geteuid() != 0:
        sys.exit("Root privileges are required.")
    if options.command == "restore":
        return restore(options.backup)
    if options.command == "allow-irreversible":
        return allow_irreversible(options.release_id)
    return {"run": run_once, "install": install, "status": status, "rollback": rollback, "finish": finish_by_hand, "selftest": selftest}[options.command]()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except TrustError as failure:
        sys.exit(f"Refused: {failure}")
