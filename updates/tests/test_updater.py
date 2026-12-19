"""The Windows updater as a whole: first installation, update, failures, rollback.

Uses updater_test.exe: the same program with a chosen directory, server and time
and without the question for administrator rights. A small program stands for
Server.exe. Build: see updates/desktop/CMakeLists.txt with SERVERGUARD_UPDATER_TESTS=ON
and the root of these tests (build/updater-trust/1.root.json).
"""

import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "installer"), str(ROOT / "updates/tests")]

from sg_trust import archive, canonical, release as releases, roles, schema
from test_controller import KEYS
from test_updates import Case

BUILD = Path(os.environ.get("SG_UPDATER_BUILD", ROOT / "build/updater"))
TRUST = BUILD.with_name(BUILD.name + "-trust")


@unittest.skipUnless((BUILD / "updater_test.exe").exists(), "The updater was not built.")
class UpdaterTest(Case):
    def setUp(self):
        super().setUp()
        self.server, self.root, self.cache = self.directory / "server", self.directory / "Program Files" / "ServerGuard Central", self.directory / "cache"
        self.entries, self.packages, self.number, self.revoked = [], {}, 0, []
        self.ranges = []
        test = self

        class Handler(SimpleHTTPRequestHandler):
            cut = 0

            def do_GET(self):
                if test.interrupt and self.path.endswith(".zip"):  # the connection breaks in the middle
                    data = Path(self.translate_path(self.path)).read_bytes()
                    start = int((self.headers.get("Range") or "bytes=0-")[6:-1])
                    test.ranges.append(start)
                    test.interrupt -= 1
                    self.send_response(206 if start else 200)
                    self.send_header("Content-Length", str(len(data) - start))
                    self.end_headers()
                    self.wfile.write(data[start:start + len(data) // 3])
                    self.close_connection = True
                    return None
                if self.headers.get("Range"):
                    data = Path(self.translate_path(self.path)).read_bytes()
                    start = int(self.headers["Range"][6:-1])
                    test.ranges.append(start)
                    self.send_response(206)
                    self.send_header("Content-Length", str(len(data) - start))
                    self.end_headers()
                    return self.wfile.write(data[start:])
                return super().do_GET()

            def log_message(self, *arguments):
                pass

        self.interrupt = 0
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(self.server)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}/"
        self.addCleanup(self.stop_desktops)

    # ------------------------------------------------------------------ help

    def stop_desktops(self):
        for process in self.desktops():
            subprocess.run(["taskkill", "/F", "/PID", str(process)], capture_output=True)
        time.sleep(0.3)

    def desktops(self):
        """Process ids of the stand-in started from this test directory."""
        text = subprocess.run(["powershell", "-NoProfile", "-Command",
                               "Get-CimInstance Win32_Process -Filter \"Name='Server.exe'\" | ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }"],
                              capture_output=True, text=True).stdout
        return [int(line.split("|")[0]) for line in text.splitlines() if str(self.directory).lower() in line.lower()]

    def release(self, component, version, files, **fields):
        release_id = schema.make_release_id("desktop", component, version)
        package = self.directory / f"{release_id}.zip"
        measured = archive.write(package, release_id, files)
        channel = "beta" if "beta" in version else "stable"
        url = schema.package_directory("desktop", channel, version) + f"{release_id}.zip"
        release = {"release_id": release_id, "product": "desktop", "component": component, "version": version, "channel": channel,
                   "released_at": "2026-12-19T00:00:00Z", "source_commit": "a" * 40, "mandatory": False, "severity": "normal",
                   "requires": {"updater": "1.0.0"}, "dependencies": [],
                   "artifacts": [{"os": "windows", "os_min": "10.0", "arch": "x86_64", "url": url} | measured],
                   "info": {"changelog": {"ru": ["Проверка"]}}} | fields
        self.entries.append({"release": release, "signature": releases.sign(release, KEYS["beta-release" if channel == "beta" else "stable"]),
                             "published_at": "2026-12-19T00:00:00Z"})
        self.packages[url] = package.read_bytes()

    def app(self, version, behavior="ok", **fields):
        self.release("app", version, {"bin/Server.exe": (BUILD / "fake_desktop.exe").read_bytes(), "bin/behavior.txt": behavior.encode(),
                                      "bin/version.txt": version.encode(), "bin/big.bin": os.urandom(3_000_000)}, **fields)

    def updater(self, version, broken=False):
        self.release("updater", version, {"ServerGuardUpdater.exe": b"MZ broken" if broken else (BUILD / "ServerGuardUpdater.exe").read_bytes(),
                                          "ServerGuardSetup.exe": b"x", "ServerGuardLauncher.exe": f"launcher {version}".encode()})

    def publish(self, now=None):
        now = now or datetime.now(timezone.utc)
        self.number += 1
        trust = roles.load_trust(TRUST)
        streams = {}
        shutil.rmtree(self.server, ignore_errors=True)
        contents = {**trust.files, **self.packages}
        for channel, key in (("stable", "stable"), ("beta", "online")):
            manifest = {"schema": 1, "product": "desktop", "channel": channel, "manifest_version": self.number,
                        "releases": [entry for entry in self.entries if entry["release"]["channel"] == channel],
                        "revoked": [{"release_id": item, "reason": "x", "revoked_at": "2026-12-19T00:00:00Z"} for item in self.revoked] if channel == "stable" else []}
            data = canonical.dumps(manifest)
            streams[f"desktop-{channel}"] = roles.make_stream(manifest, data, now)
            streams[f"desktop-{channel}"].sign(roles.signer(KEYS[key]))
            contents[f"desktop/{channel}.json"] = data
        snapshot = roles.make_snapshot(self.number, {"targets": trust.targets, **streams}, now)
        snapshot.sign(roles.signer(KEYS["online"]))
        timestamp = roles.make_timestamp(self.number, snapshot, now)
        timestamp.sign(roles.signer(KEYS["online"]))
        files = {"timestamp.json": timestamp, f"{self.number}.snapshot.json": snapshot, f"{trust.targets.signed.version}.targets.json": trust.targets,
                 **{f"{self.number}.{name}.json": role for name, role in streams.items()}}
        for name, role in files.items():
            self.write(f"tuf/metadata/{name}", role.to_bytes())
        import hashlib
        for path, data in contents.items():
            folder, _, name = path.rpartition("/")
            self.write(f"tuf/targets/{folder}/{hashlib.sha256(data).hexdigest()}.{name}", data)

    def write(self, name, data):
        path = self.server / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def run_updater(self, *arguments, now=None, url=None):
        now = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        result = subprocess.run([BUILD / "updater_test.exe", "--root", self.root, "--cache", self.cache, "--url", url or self.url, "--now", now, *arguments],
                                capture_output=True, timeout=200)
        return json.loads(result.stdout.decode("utf-8"))

    def install(self, *arguments, **options):
        return self.run_updater("--silent", *arguments, **options)

    def current(self):
        return json.loads((self.root / "current.json").read_text())

    def first_installation(self):
        self.updater("1.0.0")
        self.app("1.3.0")
        self.publish()
        answer = self.install()
        self.assertEqual(answer, {"success": True, "current": "1.3.0", "updater": "1.0.0"})

    # ----------------------------------------------------------------- tests

    def test_first_installation_and_update(self):
        self.updater("1.0.0")
        self.app("1.3.0")
        self.publish()
        answer = self.run_updater("--check", "--json")
        self.assertEqual((answer["success"], answer["current"], answer["available"], answer["changelog"]), (True, "", "1.3.0", {"ru": ["Проверка"]}))
        self.assertFalse(self.root.exists())  # looking changes nothing
        self.assertEqual(self.install()["current"], "1.3.0")
        self.assertEqual(self.current(), {"version": "1.3.0", "previous": "", "updater": "1.0.0"})
        self.assertEqual((self.root / "ServerGuardLauncher.exe").read_text(), "launcher 1.0.0")
        self.assertEqual(len(self.desktops()), 1)
        self.assertNotIn("available", self.run_updater("--check"))
        self.assertFalse((self.cache / "repository").exists())

        self.app("1.4.0")
        self.interrupt = 2  # the download breaks twice and continues where it was
        self.publish()
        self.assertEqual(self.install()["current"], "1.4.0")
        self.assertEqual(self.ranges[0], 0)
        self.assertGreater(self.ranges[1], 500_000)
        self.assertGreater(self.ranges[2], self.ranges[1])
        self.assertEqual(self.current(), {"version": "1.4.0", "previous": "1.3.0", "updater": "1.0.0"})
        self.assertEqual(len(self.desktops()), 1)  # the old one was closed, the new one runs
        self.app("1.5.0")
        self.publish()
        self.assertEqual(self.install()["current"], "1.5.0")
        self.assertEqual(sorted(path.name for path in (self.root / "versions").iterdir()), ["1.4.0", "1.5.0"])

    def test_bad_versions_are_rolled_back(self):
        self.first_installation()
        for version, behavior in (("1.4.0", "crash"), ("1.4.1", "hang")):
            with self.subTest(behavior):
                self.app(version, behavior)
                self.publish()
                answer = self.install()
                self.assertEqual((answer["success"], answer["code"]), (False, "health_timeout"))
                self.assertEqual(self.current()["version"], "1.3.0")
                self.assertEqual([path.name for path in (self.root / "versions").iterdir()], ["1.3.0"])
                time.sleep(0.5)
                self.assertEqual(len(self.desktops()), 1)  # the former version runs again

    def test_first_installation_fails(self):
        self.updater("1.0.0")
        self.app("1.3.0", "crash")
        self.publish()
        self.assertEqual(self.install()["code"], "health_timeout")
        self.assertFalse((self.root / "current.json").exists())
        self.app("1.3.1")
        self.publish()
        self.assertEqual(self.install()["current"], "1.3.1")

    def test_busy_desktop_is_not_interrupted(self):
        self.updater("1.0.0")
        self.app("1.3.0", "busy")
        self.publish()
        self.assertTrue(self.install()["success"])
        self.app("1.4.0")
        self.publish()
        answer = self.install()
        self.assertEqual((answer["code"], self.current()["version"], len(self.desktops())), ("busy", "1.3.0", 1))
        self.stop_desktops()
        self.assertEqual(self.install()["current"], "1.4.0")

    def test_rollback_by_the_user(self):
        self.first_installation()
        self.assertEqual(self.install("--rollback")["code"], "no_previous")
        self.app("1.4.0")
        self.publish()
        self.assertEqual(self.install()["current"], "1.4.0")
        self.assertEqual(self.install("--rollback")["current"], "1.3.0")
        self.assertEqual(self.current()["previous"], "1.4.0")
        self.assertEqual(self.run_updater("--check")["available"], "1.4.0")
        self.revoked = ["desktop-app-1.4.0"]
        self.app("1.4.1")
        self.publish()
        self.assertEqual(self.install()["current"], "1.4.1")
        self.revoked = ["desktop-app-1.4.0", "desktop-app-1.3.0"]
        self.app("1.4.2", requires={"updater": "9.0.0"})
        self.updater("1.0.1")
        self.publish()
        answer = self.run_updater("--check")
        self.assertEqual((answer.get("available"), answer["reason"], answer["updater_update"]), (None, "updater", True))
        self.assertEqual(self.install()["updater"], "1.0.1")
        self.assertEqual((self.root / "ServerGuardLauncher.exe").read_text(), "launcher 1.0.1")
        self.assertEqual(self.install("--rollback")["code"], "release_revoked")

    def test_broken_updater_is_refused(self):
        self.first_installation()
        self.updater("1.1.0", broken=True)
        self.publish()
        self.assertIn(self.install()["code"], ("selftest_failed",))
        self.assertEqual(self.current()["updater"], "1.0.0")
        self.assertFalse((self.root / "updater/1.1.0").exists())

    def test_what_is_offered(self):
        self.first_installation()
        self.app("1.4.0", requires={"updater": "1.0.0", "central": "1.8.0"})
        self.app("1.5.0")
        self.app("1.6.0-beta.1")
        self.publish()
        check = lambda *arguments: (answer := self.run_updater("--check", *arguments)).get("available") or answer.get("reason")
        self.assertEqual(check(), "1.5.0")
        self.assertEqual(check("--channel", "beta"), "1.6.0-beta.1")
        self.assertEqual(check("--pin", "1.4.0", "--central", "1.8.0"), "1.4.0")
        self.assertEqual(check("--pin", "1.4.0", "--central", "1.7.0"), "central")
        self.assertEqual(check("--pin", "1.3.0"), "pinned")
        self.revoked = ["desktop-app-1.5.0", "desktop-app-1.3.0"]
        self.publish()
        answer = self.run_updater("--check")
        self.assertEqual((answer["available"], answer["current_revoked"]), ("1.4.0", True))

    def test_attacks(self):
        self.first_installation()
        older = self.directory / "older"
        shutil.copytree(self.server, older)
        self.app("1.4.0")
        self.publish()
        self.assertEqual(self.run_updater("--check")["available"], "1.4.0")
        newer = self.directory / "newer"
        shutil.copytree(self.server, newer)

        def restore(source):
            shutil.rmtree(self.server)
            shutil.copytree(source, self.server)

        restore(older)
        self.assertEqual(self.run_updater("--check")["code"], "metadata_rollback")
        restore(newer)
        package = next(path for path in self.server.rglob("*.zip") if "app-1.4.0" in path.name)
        data = bytearray(package.read_bytes())
        data[5000] ^= 1
        package.write_bytes(data)
        self.assertEqual(self.install()["code"], "metadata_invalid")
        restore(newer)
        self.assertEqual(self.run_updater("--check", now=datetime.now(timezone.utc) + timedelta(days=5))["code"], "metadata_expired")
        self.assertEqual(self.run_updater("--check", url="http://127.0.0.1:9/")["code"], "network")
        self.assertEqual(self.current()["version"], "1.3.0")

    def test_installer_does_not_believe_the_coordinator(self):
        """Starts the privileged part directly with a prepared directory, as malware of the user could."""
        self.first_installation()
        self.app("1.4.0")
        self.publish()
        repository = self.server / "tuf"
        self.assertEqual(self.apply(repository, "--app", "1.4.0"), ["ready"])
        self.assertEqual(self.apply(repository, "--app", "1.3.0")[0][:15], "error downgrade")
        package = next(path for path in repository.rglob("*.zip") if "app-1.4.0" in path.name)
        package.write_bytes(package.read_bytes().replace(b"PK\x01\x02", b"PK\x01\x03", 1))
        self.assertEqual(self.apply(repository, "--app", "1.4.0")[0][:22], "error metadata_invalid")
        self.publish()
        manifest = next((self.server / "tuf/targets/desktop").glob("*.stable.json"))
        manifest.write_bytes(manifest.read_bytes().replace(b'"normal"', b'"securi"'))
        self.assertEqual(self.apply(repository, "--app", "1.4.0")[0][:22], "error metadata_invalid")
        self.assertEqual(self.current()["version"], "1.3.0")
        self.assertFalse((self.root / "versions/1.4.0").exists())

    def apply(self, source, *arguments):
        """Plays the coordinator until the installer is ready, then goes away."""
        name = f"sgtest-{os.getpid()}-{time.time_ns()}"
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateNamedPipeW.restype = ctypes.c_void_p
        pipe = kernel.CreateNamedPipeW("\\\\.\\pipe\\" + name, 3, 0, 1, 4096, 4096, 0, None)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        process = subprocess.Popen([BUILD / "updater_test.exe", "--apply", "--root", self.root, "--now", now, "--source", source, "--pipe", name, *arguments])
        kernel.ConnectNamedPipe(ctypes.c_void_p(pipe), None)
        buffer, count = ctypes.create_string_buffer(4096), ctypes.c_ulong()
        kernel.ReadFile(ctypes.c_void_p(pipe), buffer, 4096, ctypes.byref(count), None)
        lines = buffer.raw[:count.value].decode("utf-8").splitlines()
        kernel.CloseHandle(ctypes.c_void_p(pipe))
        process.wait(60)
        return lines

    def test_offline_copy(self):
        self.updater("1.0.0")
        self.app("1.3.0")
        self.publish()
        copy = self.directory / "usb stick"
        shutil.copytree(self.server / "tuf", copy)
        self.assertEqual(self.install("--offline", copy, url="http://127.0.0.1:9/")["current"], "1.3.0")


if __name__ == "__main__":
    unittest.main()
