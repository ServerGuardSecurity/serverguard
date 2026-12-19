#!/usr/bin/env python3
"""Installs, updates and rolls back the ServerGuard agent. Python 3.10+, Linux, root, no libraries.

    run        carry out the job the agent has left, or finish an interrupted one (systemd)
    install    put an agent in place that was brought over SSH:  install --from DIRECTORY
    status     show what is installed
    selftest

The agent itself only passes on a job from Central: an id and the names of
releases. What is installed is decided by signatures. Central delivers the
files, but is not trusted: it cannot make this program install foreign code.

    /usr/local/lib/serverguard-agent/
        sets/<id>/        the core and all modules of one state, never changed
        current, previous links to two of them
        updater/versions/<version>/, updater/current

Updating one module builds a new set as well, so going back always works the same way.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

HERE = Path(__file__).resolve().parent
for _directory in (HERE, HERE.parent):  # installed, or inside the folder "installer"
    if (_directory / "sg_trust").is_dir():
        sys.path.insert(0, str(_directory))
        break
sys.dont_write_bytecode = True

from sg_trust import TrustError, archive, canonical, client as clients, release as releases, schema, versions  # noqa: E402

VERSION = "1.0.0"

HOME = Path("/usr/local/lib/serverguard-agent")
ENTRY = Path("/usr/local/lib/serverguard_agent.py")
OLD_PACKAGE = Path("/usr/local/lib/sg_agent")  # agents up to 1.4.0
CONFIG = Path("/etc/serverguard-agent/config.json")
AGENT_STATE = Path("/var/lib/serverguard-agent")
STATE = Path("/var/lib/serverguard-agent-updater")
HEALTH = Path("/run/serverguard-agent/health.json")
UNITS = Path("/etc/systemd/system")
SERVICE = "serverguard-agent.service"
HEALTH_SECONDS = 120
MODULES = "sg_agent/modules/"


def log(text: str) -> None:
    print(text, flush=True)


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    sync_directory(path.parent)


def sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_json(path: Path, value) -> None:
    write_file(path, json.dumps(value, ensure_ascii=False).encode("utf-8"))


def link(path: Path, target: str) -> None:
    """Replaces a link in one step: there is no moment without it."""
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(target)
    os.replace(temporary, path)
    sync_directory(path.parent)


def linked(path: Path) -> Path | None:
    return path.resolve() if path.is_symlink() and path.resolve().is_dir() else None


def write_tree(target: Path, files: dict[str, bytes]) -> None:
    """Complete or not there. The rights are decided here, not by the package."""
    temporary = target.with_name("." + target.name + ".new")
    shutil.rmtree(temporary, ignore_errors=True)
    needed = sum(map(len, files.values()))
    target.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(target.parent).free < 2 * needed + 20 * 1024 * 1024:
        raise TrustError("disk_full", "There is not enough space on the disk.")
    os.umask(0o022)
    for name, data in files.items():
        place = temporary.joinpath(*name.split("/"))
        place.parent.mkdir(parents=True, exist_ok=True)
        with open(place, "xb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(place, 0o755 if name.endswith(("serverguard_agent.py", "serverguard_agent_updater.py")) else 0o644)
    shutil.rmtree(target, ignore_errors=True)
    os.replace(temporary, target)
    sync_directory(target.parent)


def read_tree(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*"))
            if path.is_file() and "__pycache__" not in path.parts}


# ---------------------------------------------------------------------------
# Central
# ---------------------------------------------------------------------------

class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *arguments, **keywords):
        return None  # the token must not follow to another address


class Central:
    """The connection of the agent with the same pinned certificate (see sg_agent/core/central.py)."""

    def __init__(self) -> None:
        self.reload()

    def reload(self) -> None:
        self.config = json.loads(CONFIG.read_text(encoding="utf-8"))
        self.opener = None

    def connect(self) -> urllib.request.OpenerDirector:
        address = urlsplit(self.config["central_api_url"])
        if address.scheme != "https" or not address.hostname:
            raise ValueError("central_api_url has to start with https://")
        pins = {re.sub(r"[:\s]", "", str(self.config[key])).lower() for key in ("certificate_sha256", "certificate_sha256_next") if self.config.get(key)}
        if not pins:
            context = ssl.create_default_context()
        else:
            look = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            look.check_hostname, look.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection((address.hostname, address.port or 443), timeout=10) as raw, \
                    look.wrap_socket(raw, server_hostname=address.hostname) as connection:
                certificate = connection.getpeercert(binary_form=True)
            if hashlib.sha256(certificate).hexdigest() not in pins:
                raise ssl.SSLCertVerificationError("The certificate of Central has an unknown fingerprint.")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False  # the fingerprint says more than the name
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(certificate))
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirects(), urllib.request.HTTPSHandler(context=context))

    def request(self, path: str, payload: dict | None = None, limit: int = 1024 * 1024) -> bytes:
        for attempt in range(4):
            if attempt:
                time.sleep(3 * attempt)
                self.reload()  # the agent may have renewed its token meanwhile
            request = urllib.request.Request(
                self.config["central_api_url"].rstrip("/") + path, method="GET" if payload is None else "POST",
                data=None if payload is None else json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.config.get("agent_token", "")})
            try:
                self.opener = self.opener or self.connect()
                with self.opener.open(request, timeout=30) as response:
                    data = response.read(limit + 1)
                if len(data) > limit:
                    raise TrustError("metadata_invalid", "Central sends more than announced.")
                return data
            except urllib.error.HTTPError as error:
                error.close()
                if error.code not in (401, 429) and error.code < 500 or attempt == 3:
                    raise
            except OSError:
                if attempt == 3:
                    raise
        raise AssertionError

    def fetch(self, path: str, limit: int) -> bytes | None:
        kind, _, name = path.partition("/")
        try:
            return self.request(f"/api/v1/agents/updates/{kind}/{quote(name)}", limit=limit)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise

    def report(self, job: str, status: str, code: str | None = None, text: str | None = None, progress: int = 0) -> bool:
        """Returns whether the job may go on."""
        report = {"job_id": job, "status": status, "progress": progress, "error_code": code, "error_text": text and text[:1000],
                  "set_id": set_id(linked(HOME / "current"))}
        if status in ("SUCCEEDED", "FAILED", "ROLLED_BACK"):
            write_json(STATE / "report.json", report)  # the agent sends it when this attempt fails
        answer = json.loads(self.request("/api/v1/agents/update-status", report))
        (STATE / "report.json").unlink(missing_ok=True)
        return answer.get("continue") is True


# ---------------------------------------------------------------------------
# Sets
# ---------------------------------------------------------------------------

def installed(directory: Path | None) -> dict:
    """{"core": {...}, "modules": {name: {"version", "source"}}} or an empty description."""
    return (read_json(directory / "installed.json") if directory else None) or {"schema": 1, "core": None, "modules": {}}


def set_id(directory: Path | None) -> str | None:
    return directory.name if directory and (directory / "installed.json").is_file() else None


def core_description(release: dict) -> dict:
    provides = release.get("provides") or {"module_api": 0, "modules": {}}
    return {"core": {"release_id": release["release_id"], "version": release["version"], "module_api": provides["module_api"]},
            "modules": {name: {"version": version, "source": "core"} for name, version in provides["modules"].items()}}


def module_files(files: dict[str, bytes], name: str) -> dict[str, bytes]:
    path = MODULES + name.replace(".", "/")
    return {file: data for file, data in files.items() if file == path + ".py" or file.startswith(path + "/")}


def compose(base: Path | None, packages: list[tuple[dict, dict[str, bytes]]]) -> tuple[dict, dict[str, bytes]]:
    """The description and the files of the new set. The core comes first in packages."""
    description, files = installed(base), read_tree(base) if base else {}
    files.pop("installed.json", None)
    for release, content in packages:
        if release["component"] == "core":
            old, old_files = description, files
            description, files = {"schema": 1, **core_description(release)}, dict(content)
            for name, module in old["modules"].items():
                # A module that was updated separately stays while it is newer and fits.
                new = description["modules"].get(name)
                if module["source"] != "core" and module.get("module_api") == description["core"]["module_api"] \
                        and (new is None or versions.parse(new["version"]) < versions.parse(module["version"])):
                    for file in module_files(files, name):
                        del files[file]
                    files |= module_files(old_files, name)
                    description["modules"][name] = module
        else:
            name = release["module"]["name"]
            if set(content) != set(module_files(content, name)):
                raise TrustError("archive_unsafe", f"The package of {name} contains other files.")
            for file in module_files(files, name):
                del files[file]
            files |= content
            description["modules"][name] = {"version": release["version"], "source": release["release_id"],
                                            "module_api": release["module"]["module_api"], "dependencies": release["dependencies"]}
    check_set(description)
    return description, files


def check_set(description: dict) -> None:
    if not description["core"]:
        raise TrustError("dependency_missing", "There is no core.")
    present = {"core": description["core"]["version"], **{f"module:{name}": module["version"] for name, module in description["modules"].items()}}
    for name, module in description["modules"].items():
        if module["source"] != "core" and module["module_api"] != description["core"]["module_api"]:
            raise TrustError("incompatible", f"Module {name} was made for another core.")
        releases.check_dependencies({"dependencies": module.get("dependencies", [])}, present)


def build_set(description: dict, files: dict[str, bytes]) -> Path:
    data = canonical.dumps(description)
    target = HOME / "sets" / hashlib.sha256(data).hexdigest()[:16]
    if target not in (linked(HOME / "current"), linked(HOME / "previous")):
        write_tree(target, {**files, "installed.json": data})
    return target


def try_set(directory: Path) -> None:
    """Loads all modules once in a process of its own, before anything is switched."""
    if versions.parse(installed(directory)["core"]["version"]) < versions.parse("1.5.0"):
        return  # knows no command "check"
    result = subprocess.run([sys.executable, "-B", str(directory / "serverguard_agent.py"), "check"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    if result.returncode:
        raise TrustError("selftest_failed", result.stdout.decode("utf-8", "replace").strip()[-600:] or "The new agent does not start.")


def system_versions() -> dict[str, str]:
    text = subprocess.run(["openssl", "version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout.decode()
    match = re.match(r"OpenSSL (\d+\.\d+\.\d+)", text)
    return {"python": ".".join(map(str, sys.version_info[:3])), "openssl": match[1] if match else "0.0.0"}


# ---------------------------------------------------------------------------
# Switching
# ---------------------------------------------------------------------------

def systemctl(*arguments: str) -> None:
    subprocess.run(["systemctl", *arguments], check=True, stdin=subprocess.DEVNULL, timeout=120)


def healthy(directory: Path, since: float) -> str | None:
    """None when the agent works, otherwise what is missing. The agent writes the file after a heartbeat Central has accepted."""
    health = read_json(HEALTH)
    if not isinstance(health, dict) or health.get("set_id") != set_id(directory) or health.get("heartbeat_at", 0) < since:
        return "No heartbeat of the new agent was accepted by Central."
    missing = health.get("missing_modules")
    return f"Modules were not loaded: {', '.join(missing)}." if missing else None


def wait_until_healthy(directory: Path, since: float) -> str | None:
    if versions.parse(installed(directory)["core"]["version"]) < versions.parse("1.5.0"):
        time.sleep(10)
        return None if subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0 else "The agent does not run."
    end = time.monotonic() + HEALTH_SECONDS
    while (problem := healthy(directory, since)) and time.monotonic() < end:
        time.sleep(1)
    return problem


def state_files(names: list[str], source: Path, target: Path) -> None:
    for name in names:
        file = f"{name}.json"
        if (source / file).is_file():
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(source / file, target / file)


class Journal:
    """What has to be undone when the power fails in the middle."""

    path = STATE / "journal.json"

    @classmethod
    def write(cls, **values) -> None:
        write_json(cls.path, values)

    @classmethod
    def read(cls) -> dict | None:
        return read_json(cls.path)

    @classmethod
    def clear(cls) -> None:
        cls.path.unlink(missing_ok=True)


def switch(target: Path, job: str | None, one_way: list[str] = ()) -> None:
    """Makes target current and checks it. Goes back by itself when the agent does not work."""
    old = linked(HOME / "current")
    if target == old:
        return
    backup = STATE / "state-backup"
    shutil.rmtree(backup, ignore_errors=True)
    state_files(list(one_way), AGENT_STATE, backup)
    since = time.time()
    Journal.write(step="switching", job=job, old=old and old.name, new=target.name, before=os.readlink(HOME / "previous") if old and (HOME / "previous").is_symlink() else None,
                  one_way=list(one_way), since=since)
    if old:
        link(HOME / "previous", f"sets/{old.name}")
    link(HOME / "current", f"sets/{target.name}")
    systemctl("restart", SERVICE)
    finish_switch()


def finish_switch() -> None:
    """Second half of switch(), also after a restart of the server."""
    journal = Journal.read()
    target, old = HOME / "sets" / journal["new"], HOME / "sets" / journal["old"] if journal["old"] else None
    problem = wait_until_healthy(target, journal["since"])
    if problem is None:
        remember(target)
        keep = {target, old}
        for directory in (HOME / "sets").iterdir():
            if directory not in keep:
                shutil.rmtree(directory, ignore_errors=True)
        Journal.clear()
        return
    log(f"The new agent does not work: {problem}")
    if old is None:
        Journal.clear()
        raise TrustError("health_timeout", problem)
    systemctl("stop", SERVICE)
    state_files(journal["one_way"], STATE / "state-backup", AGENT_STATE)
    link(HOME / "current", f"sets/{old.name}")
    if journal["before"]:
        link(HOME / "previous", journal["before"])
    else:
        (HOME / "previous").unlink(missing_ok=True)
    since = time.time()
    systemctl("start", SERVICE)
    shutil.rmtree(target, ignore_errors=True)
    Journal.clear()
    back = wait_until_healthy(old, since)
    raise RolledBack(problem if back is None else f"{problem} The former agent has no connection either: {back}")


class RolledBack(Exception):
    pass


def floor() -> dict[str, str]:
    return read_json(STATE / "floor.json") or {}


def remember(directory: Path) -> None:
    """From now on nothing older is accepted from Central."""
    description = installed(directory)
    write_json(STATE / "floor.json", {**floor(), "core": description["core"]["version"],
                                      **{f"module:{name}": module["version"] for name, module in description["modules"].items()}})


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

def check_job(job) -> dict:
    if not isinstance(job, dict) or not re.fullmatch(r"[0-9a-f-]{36}", str(job.get("job_id"))) or job.get("kind") not in ("install", "rollback") \
            or job.get("channel") not in schema.CHANNELS or not isinstance(job.get("release_ids"), list) or len(job["release_ids"]) > 20 \
            or not all(isinstance(item, str) and re.fullmatch(r"agent-[a-z0-9._-]{1,150}", item) for item in job["release_ids"]):
        raise TrustError("manifest_invalid", "The job is not valid.")
    return job


def open_client(fetch: clients.Fetch) -> clients.TufClient:
    root = next((path for path in (HERE / "root.json", HERE / "sg_trust/root.json", HERE.parent / "sg_trust/root.json") if path.is_file()), None)
    if root is None:
        raise TrustError("metadata_invalid", "This updater was built without root metadata.")
    client = clients.TufClient(STATE / "trust", fetch, root.read_bytes(), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    client.refresh()
    return client


def check_connection() -> None:
    """Without it a broken network would look like a bad update."""
    health = read_json(HEALTH)
    if not isinstance(health, dict) or time.time() - health.get("heartbeat_at", 0) > 120:
        raise TrustError("busy", "The present agent has no connection to Central.")


def load_packages(client: clients.TufClient, job: dict) -> list[tuple[dict, dict[str, bytes]]]:
    manifest, keys = clients.load_manifest(client, "agent", job["channel"])
    write_json(STATE / "revoked.json", [item["release_id"] for item in manifest["revoked"]])
    present = {"updater": VERSION, **system_versions()}
    packages = []
    for release_id in job["release_ids"]:
        release = releases.find(manifest, release_id, keys)
        known = {"updater": VERSION} if release["component"] == "updater" else floor()
        if versions.parse(release["version"]) < versions.parse(known.get(release["component"], "0.0.0")):
            raise TrustError("downgrade", f"{release_id} is older than what was installed here before.")
        # Central decides about its own version, everything else is checked here.
        releases.check_requirements({"requires": {name: value for name, value in release["requires"].items() if name != "central"}}, present)
        artifact = release["artifacts"][0]
        with tempfile.NamedTemporaryFile(dir=STATE, prefix="package-") as package:
            package.write(client.target(artifact["url"]))
            package.flush()
            packages.append((release, archive.contents(Path(package.name), artifact, release_id)))
    return sorted(packages, key=lambda item: (item[0]["component"] != "core", item[0]["component"]))


def install_updater(release: dict, files: dict[str, bytes]) -> None:
    target = HOME / "updater/versions" / release["version"]
    write_tree(target, files)
    result = subprocess.run([sys.executable, "-I", "-B", str(target / "serverguard_agent_updater.py"), "selftest"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    if result.returncode:
        shutil.rmtree(target, ignore_errors=True)
        raise TrustError("selftest_failed", result.stdout.decode("utf-8", "replace")[-600:])
    activate_updater(target)


def activate_updater(target: Path) -> None:
    old = linked(HOME / "updater/current")
    link(HOME / "updater/current", f"versions/{target.name}")
    for name in ("serverguard-agent-updater.service", "serverguard-agent-updater.path"):
        write_file(UNITS / name, (target / name).read_bytes(), 0o644)
    systemctl("daemon-reload")
    for directory in (HOME / "updater/versions").iterdir():
        if directory not in (target, old):
            shutil.rmtree(directory, ignore_errors=True)


def carry_out(job: dict, central: Central) -> None:
    name = job["job_id"]
    if not central.report(name, "DOWNLOADING"):
        log("The job was cancelled.")
        return
    check_connection()
    if job["kind"] == "rollback":
        target = linked(HOME / "previous")
        if target is None:
            raise TrustError("not_published", "There is no previous state.")
        revoked = set(read_json(STATE / "revoked.json") or [])
        description = installed(target)
        used = {description["core"]["release_id"], *(module["source"] for module in description["modules"].values())}
        if revoked & used:
            raise TrustError("release_revoked", f"Revoked: {', '.join(sorted(revoked & used))}.")
        one_way: list[str] = []
    else:
        packages = load_packages(open_client(central.fetch), job)
        central.report(name, "VERIFYING", progress=50)
        for release, files in [item for item in packages if item[0]["component"] == "updater"]:
            install_updater(release, files)
        packages = [item for item in packages if item[0]["component"] != "updater"]
        if not packages:
            return central.report(name, "SUCCEEDED", progress=100) and None
        target = build_set(*compose(linked(HOME / "current"), packages))
        one_way = [release["module"]["name"] for release, _ in packages if "module" in release and not release["module"]["state_reversible"]]
        try_set(target)
    central.report(name, "INSTALLING", progress=70)
    switch(target, name, one_way)
    central.report(name, "SUCCEEDED", progress=100)


@contextlib.contextmanager
def exclusive():
    import fcntl
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(STATE / "lock", "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def run() -> int:
    with exclusive():
        journal, central = Journal.read(), None
        if journal:
            log("Finishing an interrupted update.")
            central = Central()
            outcome(central, journal["job"], finish_switch if journal["step"] == "switching" else interrupted, "SUCCEEDED")
        pending = STATE / "jobs/pending.json"
        if not pending.is_file():
            return 0
        job = read_json(pending)
        pending.unlink()  # before anything else: a job is tried once
        try:
            check_job(job)
        except TrustError as error:
            log(str(error))
            return 1
        central = central or Central()
        Journal.write(step="preparing", job=job["job_id"])
        return outcome(central, job["job_id"], lambda: carry_out(job, central))


def interrupted() -> None:
    raise TrustError("interrupted", "The server was restarted before anything was changed.")


def outcome(central: Central, job: str | None, action, success: str | None = None) -> int:
    try:
        action()
        result = (success, None, None)
    except RolledBack as error:
        result = ("ROLLED_BACK", "health_timeout", str(error))
    except TrustError as error:
        result = ("FAILED", error.code, error.detail)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        result = ("FAILED", "internal", f"{type(error).__name__}: {error}")
    Journal.clear()
    if result[1]:
        log(f"{result[0]} {result[1]}: {result[2]}")
    if job and result[0]:
        try:
            central.report(job, *result, progress=100)
        except (OSError, ValueError) as error:
            log(f"The report will be sent by the agent: {error}")
    return 1 if result[1] else 0


# ---------------------------------------------------------------------------
# First installation and reinstallation over SSH
# ---------------------------------------------------------------------------

def install(source: Path, force: bool) -> int:
    """The files were brought over a verified SSH connection by an administrator, so they need no signature."""
    files = {name: data.replace(b"\r\n", b"\n") for name, data in read_tree(source / "sg_agent").items()}
    files = {f"sg_agent/{name}": data for name, data in files.items() if name.endswith(".py")}
    files["serverguard_agent.py"] = (source / "serverguard_agent.py").read_bytes().replace(b"\r\n", b"\n")

    def constant(path: str, name: str):
        match = re.search(rf'^{name} = "?([0-9][0-9A-Za-z.-]*)"?$', files[path].decode("utf-8"), re.MULTILINE)
        return match and match[1]

    version = constant("sg_agent/__init__.py", "VERSION")
    modules = {name[len(MODULES):-3].replace("/", "."): constant(name, "VERSION") for name in files
               if name.startswith(MODULES) and not name.endswith("__init__.py")}
    release = {"release_id": f"agent-core-{version}", "version": version, "component": "core",
               "provides": {"module_api": int(constant("sg_agent/__init__.py", "MODULE_API") or 0), "modules": modules}}
    with exclusive():
        for component, new in {"core": version, **{f"module:{name}": value for name, value in modules.items()}}.items():
            known = floor().get(component)
            if known and versions.parse(new) < versions.parse(known) and not force:
                log(f"Refused: {component} {known} is already installed here, {new} is older. Update the ServerGuard program first.")
                return 3
        HOME.mkdir(parents=True, exist_ok=True)
        if not (HOME / "updater/current").is_symlink() or versions.parse(linked(HOME / "updater/current").name) <= versions.parse(VERSION):
            updater = HOME / "updater/versions" / VERSION
            own = {name: data for name, data in read_tree(source / "agent_updater").items()}
            own |= {f"sg_trust/{name}": data for name, data in read_tree(source / "sg_trust").items() if name not in ("roles.py", "bundle.py")}
            if HERE != updater:
                write_tree(updater, {name: data if name.endswith(".json") else data.replace(b"\r\n", b"\n") for name, data in own.items()})
            activate_updater(updater)
        target = build_set(*compose(linked(HOME / "current"), [(release, files)]))
        try_set(target)
        old = linked(HOME / "current")
        if old and old != target:
            link(HOME / "previous", f"sets/{old.name}")
        link(HOME / "current", f"sets/{target.name}")
        link(ENTRY, "serverguard-agent/current/serverguard_agent.py")
        shutil.rmtree(OLD_PACKAGE, ignore_errors=True)
        remember(target)
        Journal.clear()
        for directory in (HOME / "sets").iterdir():
            if directory not in (target, old):
                shutil.rmtree(directory, ignore_errors=True)
        systemctl("enable", "--now", "serverguard-agent-updater.path")
        systemctl("enable", "serverguard-agent-updater.service")
    log(f"Agent {version} is in place, set {target.name}.")
    return 0


def status() -> int:
    print(json.dumps({"updater": VERSION, "current": installed(linked(HOME / "current")), "set_id": set_id(linked(HOME / "current")),
                      "previous": set_id(linked(HOME / "previous")), "floor": floor(), "journal": Journal.read()}, indent=2))
    return 0


def selftest() -> int:
    """The program starts here and can check signatures here."""
    if versions.parse_system(system_versions()["openssl"]) < (3, 0, 0, 0):
        print("OpenSSL 3.0 or newer is needed.")
        return 1
    from sg_trust import ed25519
    public = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")  # RFC 8032, test 2
    signature = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    if not ed25519.verify(public, signature, b"\x72") or ed25519.verify(public, signature, b"\x73"):
        print("Ed25519 signatures cannot be checked here.")
        return 1
    print(f"Updater {VERSION} works.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "status", "selftest"):
        commands.add_parser(name)
    command = commands.add_parser("install")
    command.add_argument("--from", dest="source", type=Path, required=True)
    command.add_argument("--force", action="store_true", help="accept an older version")
    options = parser.parse_args()
    if options.command in ("run", "install") and os.geteuid() != 0:
        sys.exit("Root privileges are required.")
    if options.command == "install":
        return install(options.source, options.force)
    return {"run": run, "status": status, "selftest": selftest}[options.command]()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except TrustError as failure:
        sys.exit(f"Refused: {failure}")
