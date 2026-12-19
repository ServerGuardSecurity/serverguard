"""Tests of the Update Controller, the receiver and the way to a client. Everything runs on this computer.

    updates/.venv/Scripts/python -m unittest discover -s updates/tests
"""

import contextlib
import hashlib
import io
import json
import logging
import shutil
import sys
import tarfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / name) for name in ("installer", "updates/controller", "updates/server", "updates/signing", "updates/tests")]

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tuf.api.exceptions import RepositoryError
from tuf.ngclient import Updater

import make_vectors
import sg_receive
import sg_sign
from sg_controller import providers, repository
from sg_controller.controller import Controller, load_config
from sg_controller.providers.github import GitHubProvider
from sg_controller.providers.website import WebsiteProvider
from sg_controller.publisher import PublishError
from sg_trust import archive, bundle, canonical, release as releases, roles, schema
from test_updates import Case

KEYS = {name: Ed25519PrivateKey.from_private_bytes(bytes([50 + number]) * 32) for number, name in enumerate((
    "root-1", "root-2", "root-3", "root-4", "stable", "stable-2", "beta-release", "beta-release-2", "online", "other"))}
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def raw(name):
    return KEYS[name].public_key().public_bytes_raw()


def make_trust(directory, previous=None, root=("root-1", "root-2", "root-3"), stable="stable", beta="beta-release",
               signers=("root-1", "root-2"), now=NOW):
    """What sg_sign.py init and root write."""
    number = 1
    directory.mkdir()
    if previous:
        number = roles.load_trust(previous).root.signed.version + 1
        for path in previous.glob("*.root.json"):
            shutil.copy(path, directory)
    files = roles.make_trust_files([raw(stable)], [raw(beta)], ["https://updates.example/"], number)
    for name, metadata in (("root", roles.make_root(number, [raw(item) for item in root], raw("online"), now)),
                           ("targets", roles.make_targets(number, [raw(stable)], raw("online"), files, now))):
        for item in signers:
            metadata.sign(roles.signer(KEYS[item]), append=True)
        (directory / f"{number}.{name}.json").write_bytes(metadata.to_bytes())
    (directory / "trust").mkdir()
    for path, data in files.items():
        (directory / path).write_bytes(data)
    return directory


def make_release(directory, version, component="core", key=None, tag=None, files=None, change=None, **fields):
    """A signed release the way a source offers it."""
    product = {"api": "central", "app": "desktop"}.get(component, "agent")
    channel = "beta" if "beta" in version else "stable"
    release_id = schema.make_release_id(product, component, version)
    place = directory / (tag or schema.tag_name(product, component, version))
    place.mkdir(parents=True)
    name = f"{release_id}.zip"
    measured = archive.write(place / name, release_id, files or {"a.py": version.encode()})
    platform = {"os": "windows", "os_min": "10.0", "arch": "x86_64"} if product == "desktop" else {
        "os": "linux", "os_versions": ["any"], "arch": "any"}
    release = make_vectors.example_release() | {
        "release_id": release_id, "product": product, "component": component, "version": version, "channel": channel,
        "artifacts": [platform | {"url": schema.package_directory(product, channel, version) + name} | measured]} | fields
    if component.startswith("module:"):
        release["module"] = {"name": component[7:], "module_api": 1, "state_reversible": True}
    signature = releases.sign(release, KEYS[key or ("beta-release" if channel == "beta" else "stable")])
    (place / bundle.RELEASE).write_text(json.dumps(release | (change or {})), "utf-8")
    (place / bundle.SIGNATURE).write_text(json.dumps(signature), "utf-8")
    return place


class ControllerCase(Case):
    def setUp(self):
        super().setUp()
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.source, self.server = self.directory / "source", self.directory / "server"
        self.source.mkdir()
        self.trust = make_trust(self.directory / "trust-1")
        self.controller = self.start()
        self.controller.import_trust(self.trust, [], NOW)

    def start(self, sources=None):
        controller = Controller({"controller": {"state_dir": str(self.directory / "state")},
                                 "sources": sources or [{"type": "directory", "path": str(self.source)}],
                                 "publish": {"type": "directory", "path": str(self.server)}}, KEYS["online"])
        self.addCleanup(controller.store.close)
        return controller

    def states(self):
        return {row["tag"]: row["state"] for row in self.controller.store.rows()}

    def reason(self, tag):
        return next(row["reason"] for row in self.controller.store.rows() if row["tag"] == tag)

    def offered(self, stream):
        return [entry["release"]["release_id"] for entry in self.controller.repository.manifest(stream)["releases"]]

    def approve(self, stream, name, *more, key="stable", trust=None, answer=None, version=None, draft_trust=None):
        """The whole way over the signing computer."""
        draft, out = self.directory / f"draft-{name}", self.directory / f"signed-{name}"
        manifest = self.controller.draft(stream, draft, version, draft_trust)
        output = io.StringIO()
        with mock.patch.object(sg_sign, "load_key", return_value=KEYS[key]), contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(output), \
                mock.patch("builtins.input", return_value=answer or f"{stream} {manifest['manifest_version']}"):
            code = sg_sign.main([str(item) for item in ("approve", draft, "--key", "x", "--trust", trust or self.trust, "--history",
                                                        self.directory / "history", "--out", out, *more)])
        return code, output.getvalue(), out

    def assert_not_approved(self, text, *arguments, **options):
        code, output, _ = self.approve(*arguments, **options)
        self.assertEqual(code, 1, output)
        self.assertIn(text, output)

    def approved(self, *arguments, **options):
        code, output, signed = self.approve(*arguments, **options)
        self.assertEqual(code, 0, output)
        return signed

    def client(self, name="client", root=1):
        """The official TUF client against the published files over HTTP."""
        if not hasattr(self, "url"):
            handler = type("Handler", (SimpleHTTPRequestHandler,), {"log_message": lambda *arguments: None})
            server = ThreadingHTTPServer(("127.0.0.1", 0), partial(handler, directory=str(self.server)))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            self.url = f"http://127.0.0.1:{server.server_port}/tuf"
        place = self.directory / name
        for folder in ("metadata", "targets"):
            (place / folder).mkdir(parents=True, exist_ok=True)
        pinned = None if (place / "metadata/root.json").exists() else (self.directory / f"trust-{root}/{root}.root.json").read_bytes()
        updater = Updater(str(place / "metadata"), f"{self.url}/metadata/", str(place / "targets"), f"{self.url}/targets/", bootstrap=pinned)
        updater.refresh()
        return updater

    def fetch(self, updater, path):
        return Path(updater.download_target(updater.get_targetinfo(path))).read_bytes()


class FlowTest(ControllerCase):
    def test_beta_reaches_the_client(self):
        make_release(self.source, "1.5.0-beta.1")
        self.controller.cycle(NOW)
        self.assertEqual(self.states(), {"agent-v1.5.0-beta.1": "PUBLISHED"})
        updater = self.client()
        manifest = canonical.loads(self.fetch(updater, "agent/beta.json"))
        schema.check_manifest(manifest, "agent", "beta")
        keys = canonical.loads(self.fetch(updater, roles.RELEASE_KEYS))
        release = releases.find(manifest, "agent-core-1.5.0-beta.1", keys)
        path = Path(updater.download_target(updater.get_targetinfo(release["artifacts"][0]["url"])))
        self.assertEqual(len(archive.read(path, release["artifacts"][0], release["release_id"])), 1)
        self.assertEqual(json.loads((self.server / "agent/beta.json").read_text("utf-8")), manifest)
        # Nothing new: nothing is signed or sent.
        before = (self.server / sg_receive.TIMESTAMP).read_bytes()
        self.controller.cycle(NOW)
        self.assertEqual((self.server / sg_receive.TIMESTAMP).read_bytes(), before)

    def test_stable_needs_the_signing_computer(self):
        make_release(self.source, "1.5.0")
        self.controller.cycle(NOW)
        self.assertEqual(self.states(), {"agent-v1.5.0": "AWAITING_SIGNATURE"})
        self.assertNotIn("agent-stable", self.controller.repository.current())
        self.assertFalse(list(self.server.rglob("*agent-core-1.5.0.zip")))

        self.assert_not_approved("Not confirmed", "agent-stable", "no", answer="yes")
        self.assert_not_approved("not signed by its keys", "agent-stable", "wrong", key="online")
        signed = self.approved("agent-stable", "1")
        self.controller.import_signed(signed, NOW)
        self.controller.cycle(NOW)
        self.assertEqual(self.states(), {"agent-v1.5.0": "PUBLISHED"})
        self.assertTrue(self.fetch(self.client(), "packages/agent/stable/1.5.0/agent-core-1.5.0.zip"))
        with self.refused("metadata_rollback"):  # the same approval does not work twice
            self.controller.import_signed(signed, NOW)

        make_release(self.source, "1.5.1")
        self.controller.cycle(NOW)
        code, output, _ = self.approve("agent-stable", "2")
        self.assertEqual((code, output.count("NEW RELEASE")), (0, 1), output)
        self.assert_not_approved("--version 3", "agent-stable", "lost")  # number 2 was signed, but never came back
        self.controller.import_signed(self.approved("agent-stable", "3", version=3), NOW)
        self.assertEqual(self.offered("agent-stable"), ["agent-core-1.5.0", "agent-core-1.5.1"])

    def test_controller_cannot_sign_stable(self):
        make_release(self.source, "1.5.0")
        self.controller.cycle(NOW)
        trust = self.controller.repository.trust()
        manifest = self.controller.make_manifest("agent-stable", trust)
        data = canonical.dumps(manifest)
        role = roles.make_stream(manifest, data, NOW)
        role.sign(self.controller.repository.signer)
        with self.refused("metadata_invalid", "agent-stable is not signed"):
            self.controller.repository.commit(trust, {"agent-stable": (role, data)}, self.controller._packages(manifest), NOW)
        self.assertNotIn("agent-stable", self.controller.repository.current())

    def test_signing_computer_distrusts_the_draft(self):
        make_release(self.source, "1.5.0")
        self.controller.cycle(NOW)
        self.controller.import_signed(self.approved("agent-stable", "1"), NOW)
        self.controller.revoke("agent-core-1.5.0", "Ошибка")
        self.controller.import_signed(self.approved("agent-stable", "2"), NOW)
        self.assertEqual(self.states(), {"agent-v1.5.0": "REVOKED"})

        manifest = self.controller.make_manifest("agent-stable", self.controller.repository.trust())
        self.controller.make_manifest = lambda *arguments: manifest | {"revoked": []}
        self.assert_not_approved("Revocations have disappeared", "agent-stable", "3")
        forged = json.loads(self.controller.store.accepted("agent-core-1.5.0")["entry"])
        forged["release"]["severity"] = "security"
        self.controller.make_manifest = lambda *arguments: manifest | {"releases": [forged]}
        self.assert_not_approved("release_signature_invalid", "agent-stable", "4")

    def test_revoked_beta(self):
        make_release(self.source, "1.5.0-beta.1")
        self.controller.cycle(NOW)
        self.controller.revoke("agent-core-1.5.0-beta.1", "Ошибка")
        self.controller.cycle(NOW)
        self.assertEqual(self.offered("agent-beta"), [])
        self.assertEqual(self.states(), {"agent-v1.5.0-beta.1": "REVOKED"})
        manifest = canonical.loads(self.fetch(self.client(), "agent/beta.json"))
        with self.refused("release_revoked"):
            releases.find(manifest, "agent-core-1.5.0-beta.1", {})
        with self.refused("manifest_invalid"):
            self.controller.revoke("agent-core-1.5.0-beta.1", "Ошибка")


class CheckTest(ControllerCase):
    def test_bad_releases_are_rejected(self):
        make_release(self.source, "1.5.0-beta.1", tag="agent-v9.0.0")
        make_release(self.source, "1.5.0-beta.2", key="other")
        make_release(self.source, "1.5.0-beta.3", change={"severity": "security"})
        make_release(self.source, "1.5.0-beta.4", key="online")
        make_release(self.source, "1.6.0", key="beta-release")
        package = make_release(self.source, "1.5.0-beta.5") / "agent-core-1.5.0-beta.5.zip"
        package.write_bytes(package.read_bytes()[:-1] + b"x")
        (make_release(self.source, "1.5.0-beta.6") / "run.sh").write_text("x")
        (make_release(self.source, "1.5.0-beta.7") / bundle.SIGNATURE).unlink()
        make_release(self.source, "1.3.0-beta.1", "app", files={"bin/Server.exe": b"x", "src/main.cpp": b"x"})
        make_release(self.source, "1.1.0-beta.1", "module:telemetry", dependencies=[{"component": "core", "range": ">=7.0.0,<8.0.0"}])
        (self.source / "v1").mkdir()
        self.controller.cycle(NOW)
        self.assertEqual(set(self.states().values()), {"REJECTED"}, self.states())
        self.assertEqual(len(self.states()), 11)
        for tag, text in (("agent-v9.0.0", "belongs to tag"), ("agent-v1.5.0-beta.4", "not signed by a key"),
                          ("agent-v1.6.0", "not signed by a key"), ("desktop-v1.3.0-beta.1", "Sources in a desktop"),
                          ("agent-v1.5.0-beta.5", "package_invalid"), ("agent-v1.5.0-beta.6", "Unexpected file"),
                          ("agent-module-telemetry-v1.1.0-beta.1", "dependency_missing")):
            self.assertIn(text, self.reason(tag))
        self.assertEqual(self.offered("agent-beta"), [])
        self.assertFalse(list(self.server.rglob("*.zip")))

    def test_order_and_dependencies(self):
        # By name the module comes first, and beta.10 comes before beta.9.
        for number in (10, 9):
            make_release(self.source, f"1.5.0-beta.{number}", provides={"module_api": 1, "modules": {"telemetry": "1.0.0"}})
        needs = [{"component": "core", "range": ">=1.5.0-beta.1,<2.0.0"}]
        make_release(self.source, "1.1.0-beta.1", "module:telemetry", dependencies=needs)
        self.controller.cycle(NOW)
        self.assertEqual(set(self.states().values()), {"PUBLISHED"})
        make_release(self.source, "1.5.0-beta.8")
        make_release(self.source, "1.1.0", "module:telemetry", dependencies=needs)
        self.controller.cycle(NOW)
        self.assertIn("downgrade", self.reason("agent-v1.5.0-beta.8"))
        self.assertIn("dependency_missing", self.reason("agent-module-telemetry-v1.1.0"))  # the core is only a beta

    def test_schema_gap(self):
        for version in ("1.8.0", "1.9.0"):
            make_release(self.source, version, "api", migration={"schema_from": ["1.7.0"], "schema_to": version,
                                                                 "class": "compatible", "expected_minutes": 1})
        self.controller.cycle(NOW)
        self.assertEqual(self.states()["central-v1.8.0"], "AWAITING_SIGNATURE")
        self.assertIn("no way from schema 1.8.0", self.reason("central-v1.9.0"))

    def test_two_sources(self):
        other = self.directory / "other"
        first = make_release(self.source, "1.5.0-beta.1")
        shutil.copytree(first, other / first.name)
        make_release(self.source, "1.5.0-beta.2")
        make_release(other, "1.5.0-beta.2", files={"a.py": b"something else"})
        self.controller = self.start([{"type": "directory", "path": str(self.source)}, {"type": "directory", "path": str(other)}])
        self.controller.sources[1].name = "second"
        self.controller.cycle(NOW)
        states = {(row["provider"], row["tag"]): row["state"] for row in self.controller.store.rows()}
        self.assertEqual(states, {
            ("directory", "agent-v1.5.0-beta.1"): "PUBLISHED", ("directory", "agent-v1.5.0-beta.2"): "PUBLISHED",
            ("second", "agent-v1.5.0-beta.1"): "DUPLICATE", ("second", "agent-v1.5.0-beta.2"): "REJECTED"})

    def test_broken_download_does_not_stop_the_others(self):
        make_release(self.source, "1.5.0-beta.1")
        make_release(self.source, "1.3.0-beta.1", "app")
        source, real = self.controller.sources[0], self.controller.sources[0].download

        def download(asset, target):
            if "desktop" in asset.locator:
                raise providers.SourceError("connection lost")
            real(asset, target)

        source.download = download
        self.controller.cycle(NOW)
        self.assertEqual(self.states(), {"agent-v1.5.0-beta.1": "PUBLISHED", "desktop-v1.3.0-beta.1": "DISCOVERED"})
        source.download = real
        self.controller.cycle(NOW)
        self.assertEqual(self.states()["desktop-v1.3.0-beta.1"], "PUBLISHED")

    def test_config(self):
        path = self.directory / "c.toml"
        path.write_text("[channels.stable]\nauto_publish = true\n")
        with self.assertRaisesRegex(ValueError, "never published automatically"):
            load_config(path)
        config = load_config(ROOT / "updates/controller/controller.toml")
        self.assertEqual([item["type"] for item in config["sources"]], ["github", "website"])
        for item in config["sources"]:
            providers.create(item)


class TrustChangeTest(ControllerCase):
    def test_stolen_release_keys_are_replaced(self):
        make_release(self.source, "1.5.0-beta.1")
        make_release(self.source, "1.5.0")
        self.controller.cycle(NOW)
        self.controller.import_signed(self.approved("agent-stable", "1"), NOW)
        self.controller.cycle(NOW)
        self.client()

        new = make_trust(self.directory / "trust-2", self.trust, stable="stable-2", beta="beta-release-2")
        with self.refused("metadata_invalid", "agent-stable is not signed"):  # the old stream is worthless under the new keys
            self.controller.import_trust(new, [], NOW)
        self.assertEqual(self.controller.repository.trust().root.signed.version, 1)
        code, output, signed = self.approve("agent-stable", "2", key="stable-2", trust=new, draft_trust=new)
        self.assertEqual(code, 0, output)
        self.assertIn("No longer offered: agent-core-1.5.0", output)
        self.controller.import_trust(new, [signed], NOW)
        self.controller.cycle(NOW)
        self.assertEqual((self.offered("agent-stable"), self.offered("agent-beta")), ([], []))
        keys = canonical.loads(self.fetch(self.client(), roles.RELEASE_KEYS))  # the client with the old root follows
        self.assertEqual(keys["channels"]["stable"], [releases.key_id(raw("stable-2"))])
        make_release(self.source, "1.5.1", key="stable")
        make_release(self.source, "1.5.2", key="stable-2")
        self.controller.cycle(NOW)
        self.assertEqual((self.states()["agent-v1.5.1"], self.states()["agent-v1.5.2"]), ("REJECTED", "AWAITING_SIGNATURE"))

    def test_root_key_is_replaced(self):
        bad = make_trust(self.directory / "bad", self.trust, root=("root-2", "root-3", "root-4"), signers=("root-3", "root-4"))
        with self.refused("metadata_invalid", "root is not signed"):  # only one of the old keys agreed
            self.controller.import_trust(bad, [], NOW)
        foreign = make_trust(self.directory / "foreign", root=("root-4", "stable-2", "other"), signers=("root-4", "other"))
        with self.refused("metadata_invalid", "another root"):
            self.controller.import_trust(foreign, [], NOW)
        self.controller.cycle(NOW)
        self.client()
        good = make_trust(self.directory / "trust-2", self.trust, root=("root-2", "root-3", "root-4"), signers=("root-2", "root-3", "root-4"))
        self.controller.import_trust(good, [], NOW)
        self.controller.cycle(NOW)
        self.client()
        self.client("new client", root=2)
        with self.refused("metadata_rollback"):
            self.controller.import_trust(self.trust, [], NOW)


class TimeTest(ControllerCase):
    def test_refresh_and_warnings(self):
        def version():
            return self.controller.repository.timestamp().signed.version

        self.controller.cycle(NOW)
        first = version()
        self.controller.cycle(NOW + timedelta(hours=5))
        self.assertEqual(version(), first)
        self.controller.cycle(NOW + timedelta(hours=7))
        self.assertEqual(version(), first + 1)
        moment = NOW
        for _ in range(60):  # four months without a new release
            moment += timedelta(days=2)
            self.controller.cycle(moment)
            for role in (self.controller.repository.timestamp(), self.controller.repository.snapshot(),
                         self.controller.repository.current()["agent-beta"]):
                self.assertGreater(role.signed.expires, moment + timedelta(days=2))
        self.assertEqual(self.controller.status(moment)["warnings"], [])
        texts = " ".join(self.controller.status(NOW + timedelta(days=320))["warnings"])
        self.assertIn("root expires", texts)
        self.assertIn("targets expires", texts)

    def test_client_notices_a_stopped_controller(self):
        self.controller.repository._sign_timestamp(self.controller.repository.snapshot(), NOW - timedelta(days=4))
        self.controller.synchronize()
        with self.assertRaisesRegex(RepositoryError, "expired"):
            self.client()


class PublishTest(ControllerCase):
    def tar(self, files):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as target:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                else:
                    info.size = len(data)
                target.addfile(info, io.BytesIO(data or b""))
        buffer.seek(0)
        return buffer

    def content(self):
        return {path: path.read_bytes() for path in self.server.rglob("*") if path.is_file()}

    def test_receiver_refuses(self):
        self.controller.cycle(NOW)
        digest, before = "a" * 64, self.content()
        stamp = json.loads((self.server / sg_receive.TIMESTAMP).read_bytes())
        older, missing = json.loads(json.dumps(stamp)), json.loads(json.dumps(stamp))
        older["signed"]["version"] -= 1
        missing["signed"]["meta"]["snapshot.json"]["version"] += 1
        snapshot = next((self.server / "tuf/metadata").glob("*.snapshot.json")).name
        for name, data in (("../evil", b"x"), ("/etc/cron.d/evil", b"x"), ("tuf/metadata/../../evil", b"x"), ("index.html", b"x"),
                           ("tuf/targets/x/evil.zip", b"x"), (f"tuf/targets/../{digest}.evil", b"x"), ("tuf/metadata/root.json", b"x"),
                           (f"tuf/targets/x/{digest}.link", None), (f"tuf/metadata/{snapshot}", b"changed"), (sg_receive.AUDIT, b"rewritten"),
                           (sg_receive.TIMESTAMP, json.dumps(older).encode()), (sg_receive.TIMESTAMP, json.dumps(missing).encode())):
            with self.subTest(name, data=data and data[:20]), self.assertRaises(sg_receive.Refused):
                sg_receive.receive(self.server, self.tar({name: data}))
        self.assertEqual(self.content(), before)

    def test_receiver_as_ssh_command(self):
        import os
        import subprocess
        self.controller.cycle(NOW)
        for request, code in (("list", 0), ("", 1), ("rm -rf /", 1), ("put; id", 1)):
            result = subprocess.run([sys.executable, ROOT / "updates/server/sg_receive.py", self.server], stdin=subprocess.DEVNULL,
                                    env=os.environ | {"SSH_ORIGINAL_COMMAND": request}, capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr)
            if not code:
                self.assertEqual(json.loads(result.stdout), sg_receive.listing(self.server))

    def test_old_state_is_not_published_again(self):
        self.controller.cycle(NOW)
        state, backup = self.directory / "state/repository", self.directory / "backup"
        shutil.copytree(state, backup)
        make_release(self.source, "1.5.0-beta.1")
        self.controller.cycle(NOW)
        shutil.rmtree(state)
        shutil.copytree(backup, state)
        with self.assertRaisesRegex(PublishError, "go back"):
            self.controller.synchronize()

    def test_interrupted_publication(self):
        """The server fails at every possible point. Clients always see a complete state."""
        make_release(self.source, "1.5.0-beta.1")
        self.controller.cycle(NOW)
        self.client()
        make_release(self.source, "1.5.0-beta.2")
        real = sg_receive.os.replace
        for count in range(30):
            left = iter(range(count))

            def interrupted(source, target):
                if str(self.server) in str(target) and next(left, None) is None:
                    raise OSError("disk failure")
                real(source, target)

            try:
                with mock.patch.object(sg_receive.os, "replace", interrupted):
                    self.controller.cycle(NOW)
                break
            except PublishError:
                manifest = canonical.loads(self.fetch(self.client(), "agent/beta.json"))
                self.assertIn(len(manifest["releases"]), (1, 2))
        self.assertGreater(count, 2)
        self.assertEqual(len(canonical.loads(self.fetch(self.client(), "agent/beta.json"))["releases"]), 2)

    def test_crash_while_signing(self):
        """Power fails at every write of the repository. The next round repairs it."""
        real = repository.write
        make_release(self.source, "1.5.0-beta.1")
        for count in range(30):
            left = iter(range(count))

            def interrupted(path, data):
                if next(left, None) is None:
                    raise KeyboardInterrupt
                real(path, data)

            try:
                with mock.patch.object(repository, "write", interrupted):
                    self.controller.cycle(NOW)
                break
            except KeyboardInterrupt:
                self.controller = self.start()
                self.controller.repository.trust().check()
        self.assertGreater(count, 4)
        self.assertEqual(self.states(), {"agent-v1.5.0-beta.1": "PUBLISHED"})
        self.assertTrue(self.fetch(self.client(), "packages/agent/beta/1.5.0-beta.1/agent-core-1.5.0-beta.1.zip"))

    def test_one_controller_at_a_time(self):
        second = self.start()
        with self.controller.alone(), self.refused("busy"), second.alone():
            pass
        with second.alone():
            pass

    def test_audit_chain(self):
        make_release(self.source, "1.5.0-beta.1")
        self.controller.cycle(NOW)
        lines = (self.server / sg_receive.AUDIT).read_text("utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 3)
        previous = "0" * 64
        for line in lines:
            self.assertEqual(json.loads(line)["previous"], previous)
            previous = hashlib.sha256(line.encode()).hexdigest()


class Http(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(dict(self.headers))
        status, headers, body = self.server.answer(self.path, self.headers)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class ProviderTest(Case):
    def serve(self, answer):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Http)
        server.answer, server.requests = answer, []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        server.url = f"http://127.0.0.1:{server.server_port}"
        return server

    def test_github(self):
        storage = self.serve(lambda path, headers: (200, {}, b"content"))
        page = [{"id": 7, "tag_name": "agent-v1.5.0", "draft": False, "assets": [{"id": 9, "name": "release.json", "size": 7}]},
                {"id": 8, "tag_name": "x", "draft": True, "assets": []}]

        def answer(path, headers):
            if "/assets/" in path:
                return 302, {"Location": storage.url + "/file"}, b""
            if headers.get("If-None-Match") == '"1"':
                return 304, {}, b""
            return 200, {"ETag": '"1"'}, json.dumps(page).encode()

        api = self.serve(answer)
        token = self.directory / "token"
        token.write_text("secret\n")
        provider = GitHubProvider("owner/name", str(token), api.url)
        for _ in range(2):  # the second answer is 304
            release, = provider.list_releases()
            self.assertEqual((release.source_id, release.tag), ("7", "agent-v1.5.0"))
        target = io.BytesIO()
        provider.download(release.assets[0], target)
        self.assertEqual(target.getvalue(), b"content")
        self.assertTrue(all(headers["Authorization"] == "Bearer secret" for headers in api.requests))
        self.assertNotIn("Authorization", storage.requests[0])  # the token stays with GitHub
        for size in (6, 8):
            with self.assertRaises(providers.SourceError):
                provider.download(providers.SourceAsset("a", size, "9"), io.BytesIO())

    def test_bad_answers(self):
        for body, status in ((b"not json", 200), (b"{}", 200), (b'[{"id": 1}]', 200), (b"", 500), (b"", 401)):
            server = self.serve(lambda path, headers, answer=(status, {}, body): answer)
            with self.subTest(body=body, status=status), self.assertRaises(providers.SourceError):
                GitHubProvider("owner/name", api=server.url).list_releases()
            with self.subTest(website=body, status=status), self.assertRaises(providers.SourceError):
                WebsiteProvider(server.url + "/index.json").list_releases()
        for url in ("http://example.com/x", "file:///etc/passwd", "ftp://example.com/x"):
            with self.subTest(url), self.assertRaises(providers.SourceError):
                providers.open_url(url)
        server = self.serve(lambda path, headers: (302, {"Location": "http://example.com/"}, b""))
        with self.assertRaisesRegex(providers.SourceError, "Only HTTPS"):
            providers.open_url(server.url)

    def test_website(self):
        index = {"schema": 1, "releases": [{"source_id": "a", "tag": "agent-v1.5.0", "assets": [
            {"name": "release.json", "size": 4, "url": "agent/release.json"}, {"name": "x", "size": 1, "url": "https://evil.example/x"}]}]}
        server = self.serve(lambda path, headers: (200, {}, b"data" if path == "/releases/agent/release.json" else json.dumps(index).encode()))
        provider = WebsiteProvider(server.url + "/releases/index.json")
        release, = provider.list_releases()
        target = io.BytesIO()
        provider.download(release.assets[0], target)
        self.assertEqual(target.getvalue(), b"data")
        with self.assertRaisesRegex(providers.SourceError, "another server"):
            provider.download(release.assets[1], io.BytesIO())


if __name__ == "__main__":
    unittest.main()
