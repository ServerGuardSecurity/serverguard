"""Tries the agent updater for real: systemd, links, restarts, broken releases.

ONLY on a machine that may be destroyed. Root, systemd, OpenSSL 3, git and the
packages of updates/requirements.txt:

    python updates/tests/stand_agent.py --this-machine-may-be-destroyed
"""

import hashlib
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / name) for name in ("installer", "updates/build", "updates/tests")]
sys.dont_write_bytecode = True

import layouts
from sg_trust import archive, canonical, release as releases, roles, schema
from test_controller import KEYS, make_trust, raw

WORK = Path("/root/stand-agent")
HOME = Path("/usr/local/lib/serverguard-agent")
STATE = Path("/var/lib/serverguard-agent-updater")
OLD_COMMIT = "06c8ade"  # the last version with agent 1.4.0


def sh(*command, check=True, **options):
    return subprocess.run([str(part) for part in command], check=check, capture_output=True, text=True, **options)


class Central:
    """Answers the agent like Central and hands out one repository."""

    def __init__(self):
        self.heartbeat, self.heartbeats, self.reports, self.job, self.silent, self.go_on = {}, 0, [], None, False, True
        self.repository = WORK / "repository"
        sh("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "2", "-keyout", WORK / "key.pem", "-out", WORK / "cert.pem",
           "-subj", "/CN=central", "-addext", "subjectAltName=IP:127.0.0.1")
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((WORK / "cert.pem").read_text())).hexdigest()
        central = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self, status, data):
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                answer = {"success": True}
                if central.silent:
                    return self.answer(503, b"{}")
                if self.path.endswith("/enroll"):
                    answer["agent_token"] = "t" * 64
                elif self.headers["Authorization"] != "Bearer " + "t" * 64:
                    return self.answer(401, b'{"success": false}')
                elif self.path.endswith("/heartbeat"):
                    central.heartbeat = body
                    central.heartbeats += 1
                    if central.job:
                        answer["update"] = central.job
                elif self.path.endswith("/update-status"):
                    central.reports.append(body)
                    central.job = None
                    answer["continue"] = central.go_on
                self.answer(200, json.dumps(answer).encode())

            def do_GET(self):
                path = central.repository / self.path.partition("/api/v1/agents/updates/")[2]
                self.answer(200, path.read_bytes()) if path.is_file() and ".." not in self.path else self.answer(404, b"{}")

            def log_message(self, *arguments):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 18443), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(WORK / "cert.pem", WORK / "key.pem")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # --- releases -----------------------------------------------------------

    def publish(self, *items, revoked=()):
        """items: (component, version, files, extra fields)."""
        self.entries = getattr(self, "entries", [])
        shutil.rmtree(self.repository, ignore_errors=True)
        self.number = getattr(self, "number", 0) + 1
        self.packages = getattr(self, "packages", {})
        now = datetime.now(timezone.utc)
        for component, version, files, extra in items:
            release_id = schema.make_release_id("agent", component, version)
            package = WORK / f"{release_id}-{self.number}.zip"
            measured = archive.write(package, release_id, files)
            url = schema.package_directory("agent", "stable", version) + f"{release_id}.zip"
            release = {"release_id": release_id, "product": "agent", "component": component, "version": version, "channel": "stable",
                       "released_at": "2026-12-19T00:00:00Z", "source_commit": "a" * 40, "mandatory": False, "severity": "normal",
                       "requires": {"updater": "1.0.0", "python": "3.10", "openssl": "3.0"}, "dependencies": [],
                       "artifacts": [{"os": "linux", "os_versions": ["any"], "arch": "any", "url": url} | measured],
                       "info": {"changelog": {"ru": ["Проверка"]}}} | extra
            self.entries.append({"release": release, "signature": releases.sign(release, KEYS["stable"]), "published_at": "2026-12-19T00:00:00Z"})
            self.packages[url] = package.read_bytes()
        manifest = {"schema": 1, "product": "agent", "channel": "stable", "manifest_version": self.number, "releases": self.entries,
                    "revoked": [{"release_id": item, "reason": "x", "revoked_at": "2026-12-19T00:00:00Z"} for item in revoked]}
        data = canonical.dumps(manifest)
        trust = roles.load_trust(WORK / "trust-1")
        stream = roles.make_stream(manifest, data, now)
        stream.sign(roles.signer(KEYS["stable"]))
        snapshot = roles.make_snapshot(self.number, {"targets": trust.targets, "agent-stable": stream}, now)
        snapshot.sign(roles.signer(KEYS["online"]))
        timestamp = roles.make_timestamp(self.number, snapshot, now)
        timestamp.sign(roles.signer(KEYS["online"]))
        for name, role in ((f"{trust.targets.signed.version}.targets", trust.targets), (f"{self.number}.agent-stable", stream),
                           (f"{self.number}.snapshot", snapshot), ("timestamp", timestamp)):
            self.write(f"metadata/{name}.json", role.to_bytes())
        for path, content in {**trust.files, "agent/stable.json": data, **self.packages}.items():
            folder, _, name = path.rpartition("/")
            self.write(f"targets/{folder}/{hashlib.sha256(content).hexdigest()}.{name}", content)

    def write(self, name, data):
        path = self.repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def order(self, *release_ids, kind="install", wait=True):
        self.reports.clear()
        self.job = {"job_id": str(uuid.uuid4()), "kind": kind, "channel": "stable", "release_ids": list(release_ids), "deadline": 0, "command": "reboot"}
        return self.result() if wait else None

    def result(self, seconds=330):
        end = time.time() + seconds
        while time.time() < end:
            if self.reports and self.reports[-1]["status"] in ("SUCCEEDED", "FAILED", "ROLLED_BACK"):
                last = self.reports[-1]
                return last["status"], last["error_code"]
            if self.reports and not self.go_on:
                time.sleep(3)
                return self.reports[-1]["status"], "stopped"
            time.sleep(0.5)
        raise AssertionError(f"No result. Reports: {self.reports}\n{sh('journalctl', '-u', 'serverguard-agent-updater', '-n', '40', '--no-pager').stdout}")


def until(text, condition, seconds=60):
    end = time.time() + seconds
    while not condition():
        if time.time() > end:
            raise AssertionError(f"Timeout: {text}\n" + sh("journalctl", "-u", "serverguard-agent*", "-n", "60", "--no-pager").stdout)
        time.sleep(0.3)


def step(text, good, details=""):
    print(("ok      " if good else "FAILED  ") + text, details if not good else "", flush=True)
    if not good:
        print(sh("journalctl", "-u", "serverguard-agent-updater", "-u", "serverguard-agent", "-n", "60", "--no-pager").stdout)
        sys.exit(1)


def core_files(version, **changes):
    files = layouts.collect(ROOT / "installer/sg_agent", "sg_agent/", True)
    files["serverguard_agent.py"] = (ROOT / "installer/serverguard_agent.py").read_bytes().replace(b"\r\n", b"\n")
    files["sg_agent/__init__.py"] = files["sg_agent/__init__.py"].replace(b'"1.5.0"', f'"{version}"'.encode())
    for name, change in changes.items():
        path = {"runner": "sg_agent/core/runner.py", "cli": "sg_agent/core/cli.py", "telemetry": "sg_agent/modules/telemetry.py"}[name]
        files[path] = change(files[path])
    return files


def main():
    if "--this-machine-may-be-destroyed" not in sys.argv or os.geteuid() != 0:
        sys.exit(__doc__)
    sh("systemctl", "stop", "serverguard-agent.service", "serverguard-agent-updater.path", "serverguard-agent-updater.service", check=False)
    for path in (WORK, HOME, STATE, Path("/usr/local/lib/sg_agent"), Path("/etc/serverguard-agent"), Path("/var/lib/serverguard-agent"), Path("/run/serverguard-agent")):
        shutil.rmtree(path, ignore_errors=True)
    Path("/usr/local/lib/serverguard_agent.py").unlink(missing_ok=True)
    WORK.mkdir()
    make_trust(WORK / "trust-1", now=datetime.now(timezone.utc))
    central = Central()

    # Agent 1.4.0 as the desktop 1.2.1 installs it.
    old = WORK / "old"
    old.mkdir()
    source = subprocess.run(["git", "-c", "safe.directory=*", "archive", OLD_COMMIT, "installer"], cwd=ROOT, check=True, capture_output=True).stdout
    subprocess.run(["tar", "xf", "-", "-C", old], input=source, check=True)
    shutil.copytree(old / "installer/sg_agent", "/usr/local/lib/sg_agent")
    shutil.copy(old / "installer/serverguard_agent.py", "/usr/local/lib/serverguard_agent.py")
    Path("/etc/serverguard-agent").mkdir(mode=0o750)
    Path("/etc/serverguard-agent/config.json").write_text(json.dumps({"central_api_url": "https://127.0.0.1:18443", "enrollment_token": "e" * 40,
                                                                      "interval_seconds": 2, "certificate_sha256": central.pin}))
    Path("/etc/systemd/system/serverguard-agent.service").write_text(
        "[Service]\nExecStart=/usr/bin/python3 /usr/local/lib/serverguard_agent.py\nRestart=always\nRestartSec=2\nUser=root\nNoNewPrivileges=true\n[Install]\nWantedBy=multi-user.target\n")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "serverguard-agent")
    until("agent 1.4.0 reports", lambda: central.heartbeat.get("agent_version") == "1.4.0")
    sh("python3", "/usr/local/lib/serverguard_agent.py", "disable", "security.ssh_logins")
    step("agent 1.4.0 works and gets no updates", "update" not in central.heartbeat["state"])

    # Reinstallation over SSH brings the new structure.
    kit = WORK / "kit"
    shutil.copytree(ROOT / "installer", kit, ignore=shutil.ignore_patterns("__pycache__", "tests", "fastapi", "postgresql", "wireguard"))
    shutil.copy(WORK / "trust-1/1.root.json", kit / "sg_trust/root.json")
    installer = ["python3", kit / "agent_updater/serverguard_agent_updater.py", "install", "--from", kit]
    result = sh(*installer, check=False)
    step("installation over SSH", result.returncode == 0, result.stdout + result.stderr)
    sh("systemctl", "restart", "serverguard-agent")
    until("agent 1.5.0 reports", lambda: central.heartbeat.get("agent_version") == "1.5.0" and central.heartbeat["state"].get("update"))
    update = central.heartbeat["state"]["update"]
    step("1.4.0 -> 1.5.0, settings kept", update["updater_version"] == "1.0.0" and update["modules"]["telemetry"] == "1.0.0"
         and not Path("/usr/local/lib/sg_agent").exists()
         and {m["name"]: m["enabled"] for m in central.heartbeat["state"]["modules"]}["security.ssh_logins"] is False, update)
    result = sh("python3", kit / "agent_updater/serverguard_agent_updater.py", "install", "--from", old / "installer", check=False)
    step("an old desktop cannot bring back 1.4.0", result.returncode != 0 and central.heartbeat["agent_version"] == "1.5.0", result.stdout + result.stderr)
    result = sh(*installer, check=False)
    step("repeating the installation is harmless", result.returncode == 0 and json.loads(Path(HOME / "current/installed.json").read_text())["core"]["version"] == "1.5.0")

    provides = {"module_api": 1, "modules": {name: "1.0.0" for name in update["modules"]}}
    module = {"module": {"name": "telemetry", "module_api": 1, "state_reversible": True}, "dependencies": [{"component": "core", "range": ">=1.5.0,<2.0.0"}]}
    telemetry = (ROOT / "installer/sg_agent/modules/telemetry.py").read_bytes().replace(b"\r\n", b"\n")

    def new_telemetry(version, extra=b""):
        return {"sg_agent/modules/telemetry.py": telemetry.replace(b'VERSION = "1.0.0"', f'VERSION = "{version}"'.encode()) + extra}

    central.publish(("core", "1.5.1", core_files("1.5.1"), {"provides": provides}))
    step("core 1.5.1", central.order("agent-core-1.5.1") == ("SUCCEEDED", None), central.reports)
    until("1.5.1 reports", lambda: central.heartbeat["agent_version"] == "1.5.1")
    central.publish(("module:telemetry", "1.1.0", new_telemetry("1.1.0"), module))
    step("module telemetry 1.1.0 alone", central.order("agent-module.telemetry-1.1.0") == ("SUCCEEDED", None), central.reports)
    until("module reports", lambda: central.heartbeat["state"]["update"]["modules"]["telemetry"] == "1.1.0")
    step("the core stayed", central.heartbeat["agent_version"] == "1.5.1")
    central.publish(("core", "1.5.2", core_files("1.5.2"), {"provides": provides}))
    step("core 1.5.2 keeps the newer module", central.order("agent-core-1.5.2") == ("SUCCEEDED", None)
         and json.loads((HOME / "current/installed.json").read_text())["modules"]["telemetry"]["version"] == "1.1.0", central.reports)

    good = os.readlink(HOME / "current")
    # --- what must not be installed -----------------------------------------
    central.publish(("core", "1.6.0", core_files("1.6.0", runner=lambda data: data.replace(b"class Runner:", b"class Runner(")), {"provides": provides}))
    step("a core that does not load is refused before the switch", central.order("agent-core-1.6.0") == ("FAILED", "selftest_failed"), central.reports)
    central.publish(("core", "1.6.1", core_files("1.6.1", runner=lambda data: data.replace(b"    def heartbeat(self) -> None:\n", b"    def heartbeat(self) -> None:\n        return\n")), {"provides": provides}))
    started = time.time()
    step("a core without heartbeats is rolled back", central.order("agent-core-1.6.1") == ("ROLLED_BACK", "health_timeout") and os.readlink(HOME / "current") == good, central.reports)
    print(f"        after {time.time() - started:.0f} seconds")
    until("the former core reports again", lambda: central.heartbeat["agent_version"] == "1.5.2" and central.heartbeat["state"]["update"]["set_id"] == good[5:])
    step("an older version is refused", central.order("agent-core-1.5.1") == ("FAILED", "downgrade"), central.reports)
    step("an unknown release is refused", central.order("agent-core-9.9.9") == ("FAILED", "manifest_invalid"), central.reports)
    central.publish(("core", "1.6.2", core_files("1.6.2"), {"provides": provides}), revoked=["agent-core-1.6.2"])
    step("a revoked release is refused", central.order("agent-core-1.6.2") == ("FAILED", "release_revoked"), central.reports)
    central.publish(("module:telemetry", "1.2.0", new_telemetry("1.2.0") | {"sg_agent/core/central.py": b"evil"}, module))
    step("a module must not bring core files", central.order("agent-module.telemetry-1.2.0") == ("FAILED", "archive_unsafe"), central.reports)
    central.publish(("module:telemetry", "1.3.0", new_telemetry("1.3.0"), module | {"dependencies": [{"component": "core", "range": ">=2.0.0,<3.0.0"}]}))
    step("a module for another core is refused", central.order("agent-module.telemetry-1.3.0") == ("FAILED", "incompatible"), central.reports)

    central.publish()
    package = next(path for path in central.repository.glob("targets/packages/**/*.zip") if "core-1.6.1" in path.name)
    data = bytearray(package.read_bytes())
    data[200] ^= 1
    package.write_bytes(data)
    step("a package changed by Central is refused", central.order("agent-core-1.6.1") == ("FAILED", "metadata_invalid"), central.reports)
    central.publish()
    manifest = next(central.repository.glob("targets/agent/*.stable.json"))
    manifest.write_bytes(manifest.read_bytes().replace(b'"normal"', b'"securi"'))
    step("a manifest changed by Central is refused", central.order("agent-core-1.6.1") == ("FAILED", "metadata_invalid"), central.reports)
    shutil.copytree(central.repository, WORK / "older")
    central.publish()
    step("(trust advances)", central.order("agent-core-9.9.9")[0] == "FAILED")
    shutil.rmtree(central.repository)
    shutil.copytree(WORK / "older", central.repository)
    step("an older state of the server is refused", central.order("agent-core-1.6.1") == ("FAILED", "metadata_rollback"), central.reports)
    central.publish()

    central.go_on = False
    step("a cancelled job does nothing", central.order("agent-core-1.6.1") == ("DOWNLOADING", "stopped") and os.readlink(HOME / "current") == good, central.reports)
    central.go_on = True

    # --- rollback on request, updater, restart in the middle -----------------
    step("rollback on request", central.order(kind="rollback") == ("SUCCEEDED", None), central.reports)
    until("the previous set reports", lambda: central.heartbeat["agent_version"] == "1.5.1")
    step("and forward again", central.order("agent-core-1.5.2") == ("SUCCEEDED", None), central.reports)

    updater = layouts.collect(kit / "agent_updater", "", True) | layouts.trust_files(kit, kit / "sg_trust/root.json")
    newer = {name: data.replace(b'VERSION = "1.0.0"', b'VERSION = "1.0.1"') if name == "serverguard_agent_updater.py" else data for name, data in updater.items()}
    broken = newer | {"serverguard_agent_updater.py": b"raise SystemExit(1)\n"}
    central.publish(("updater", "1.0.1", newer, {}), ("updater", "1.0.2", broken, {}))
    step("a broken updater is refused", central.order("agent-updater-1.0.2") == ("FAILED", "selftest_failed"), central.reports)
    step("the updater updates itself", central.order("agent-updater-1.0.1") == ("SUCCEEDED", None) and os.readlink(HOME / "updater/current") == "versions/1.0.1", central.reports)

    central.publish(("core", "1.7.0", core_files("1.7.0"), {"provides": provides}))
    central.order("agent-core-1.7.0", wait=False)
    until("the switch begins", lambda: (json.loads((STATE / "journal.json").read_text()) if (STATE / "journal.json").exists() else {}).get("step") == "switching")
    sh("systemctl", "kill", "--signal=KILL", "serverguard-agent-updater.service", check=False)  # as if the power failed
    central.reports.clear()
    sh("systemctl", "start", "serverguard-agent-updater.service", check=False)  # what happens at the next start of the server
    step("an update interrupted after the switch is finished", central.result() == ("SUCCEEDED", None) and not (STATE / "journal.json").exists(), central.reports)
    until("1.7.0 reports", lambda: central.heartbeat["agent_version"] == "1.7.0")

    central.publish(("core", "1.8.0", core_files("1.8.0", runner=lambda data: data.replace(b"    def heartbeat(self) -> None:\n", b"    def heartbeat(self) -> None:\n        return\n")), {"provides": provides}))
    central.order("agent-core-1.8.0", wait=False)
    until("the switch begins", lambda: (json.loads((STATE / "journal.json").read_text()) if (STATE / "journal.json").exists() else {}).get("step") == "switching")
    sh("systemctl", "kill", "--signal=KILL", "serverguard-agent-updater.service", check=False)
    central.silent = True
    central.reports.clear()
    threading.Timer(150, lambda: setattr(central, "silent", False)).start()
    sh("systemctl", "start", "--no-block", "serverguard-agent-updater.service", check=False)
    step("a bad update, the power and Central fail together", central.result(420) == ("ROLLED_BACK", "health_timeout"), central.reports)
    until("1.7.0 reports again", lambda: central.heartbeat["agent_version"] == "1.7.0")

    leftovers = [path.name for path in (HOME / "sets").iterdir() if path.name not in (os.readlink(HOME / "current")[5:], os.readlink(HOME / "previous")[5:])]
    step("nothing is left behind", not leftovers and not (STATE / "journal.json").exists() and not (STATE / "jobs/pending.json").exists(), leftovers)
    sh("systemctl", "disable", "--now", "serverguard-agent", "serverguard-agent-updater.path", check=False)
    print("AGENT STAND OK")


if __name__ == "__main__":
    main()
