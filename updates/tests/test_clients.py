"""The same attacks against both TUF clients: installer/sg_trust/client.py and updates/desktop/core.cpp.

The C++ client is tested when its test program exists (build/updater/tool.exe or
SG_TOOL). The repositories are written with python-tuf, not with our own code.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "installer"), str(ROOT / "updates/tests")]

from tuf.api.metadata import Metadata

from sg_trust import TrustError, client as clients, ed25519, roles
from test_controller import KEYS, raw
from test_updates import Case

TOOL = Path(os.environ.get("SG_TOOL", ROOT / "build/updater/tool.exe"))
NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)
CONTENT = b"content of the package"
MANIFEST, PACKAGE = "agent/stable.json", "packages/agent/stable/1.5.0/agent-core-1.5.0.zip"


class Repository:
    """One valid repository whose parts can be replaced by bad ones."""

    def __init__(self, directory: Path):
        self.directory = directory
        self.versions = {"root": 1, "targets": 1, "agent-stable": 1, "snapshot": 1, "timestamp": 1}
        self.root_keys, self.online = ("root-1", "root-2", "root-3"), "online"
        self.change = {}  # role -> function(metadata) before signing
        self.after = {}  # role -> function(bytes) -> bytes after signing
        self.signers = {"root": ("root-1", "root-2"), "targets": ("root-1", "root-2"), "agent-stable": ("stable",),
                        "snapshot": ("online",), "timestamp": ("online",)}
        self.publish()

    def write(self, name: str, data: bytes) -> None:
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def finish(self, name: str, metadata: Metadata) -> Metadata:
        if name in self.change:
            self.change[name](metadata)
        for key in self.signers[name]:
            metadata.sign(roles.signer(KEYS[key]), append=True)
        data = self.after.get(name, lambda value: value)(metadata.to_bytes())
        self.write("metadata/" + ("timestamp.json" if name == "timestamp" else f"{self.versions[name]}.{name}.json"), data)
        return metadata

    def publish(self, now: datetime = NOW) -> None:
        from tuf.api.metadata import TargetFile, Targets
        files = roles.make_trust_files([raw("stable")], [raw("beta-release")], ["https://updates.example/"], 1)
        version = self.versions
        self.finish("root", roles.make_root(version["root"], [raw(key) for key in self.root_keys], raw(self.online), now))
        targets = self.finish("targets", roles.make_targets(version["targets"], [raw("stable")], raw(self.online), files, now))
        self.content = {MANIFEST: b"{}", PACKAGE: CONTENT, **files}
        listed = {path: TargetFile.from_data(path, self.content[path], ["sha256"]) for path in (MANIFEST, PACKAGE)}
        stream = self.finish("agent-stable", Metadata(Targets(version=version["agent-stable"], expires=roles.expiry("stable", now), targets=listed)))
        snapshot = self.finish("snapshot", roles.make_snapshot(version["snapshot"], {"targets": targets, "agent-stable": stream}, now))
        self.finish("timestamp", roles.make_timestamp(version["timestamp"], snapshot, now))
        for path, data in self.content.items():
            folder, _, name = path.rpartition("/")
            self.write(f"targets/{folder}/{hashlib.sha256(data).hexdigest()}.{name}", data)

    def next(self, *names: str) -> None:
        for name in names:
            self.versions[name] += 1
        self.publish()


class PythonClient:
    def __init__(self, state: Path, root: bytes, repository: Path):
        self.state, self.root, self.repository = state, root, repository

    def run(self, *targets: str, now: datetime = NOW) -> str:
        try:
            client = clients.TufClient(self.state, clients.directory_source(self.repository), self.root, now.strftime("%Y-%m-%dT%H:%M:%SZ"))
            client.refresh()
            return " ".join(hashlib.sha256(client.target(path)).hexdigest() for path in targets or (PACKAGE,))
        except TrustError as error:
            return error.code


class ToolClient(PythonClient):
    def run(self, *targets: str, now: datetime = NOW) -> str:
        root = self.state.with_suffix(".root")
        root.write_bytes(self.root)
        result = subprocess.run([TOOL, "tuf", self.state, root, self.repository, now.strftime("%Y-%m-%dT%H:%M:%SZ"), *(targets or (PACKAGE,))],
                                capture_output=True, text=True, timeout=60)
        if result.returncode not in (0, 1):
            return f"crash {result.returncode}"
        return result.stdout.split(":")[0] if result.returncode else " ".join(result.stdout.split())


class AttackTest(Case):
    client_class = PythonClient
    GOOD = hashlib.sha256(CONTENT).hexdigest()

    def setUp(self):
        super().setUp()
        self.repository = Repository(self.directory / "repository")
        root = (self.directory / "repository/metadata/1.root.json").read_bytes()
        self.client = self.client_class(self.directory / "state", root, self.directory / "repository")

    def check(self, expected, *targets, **options):
        self.assertEqual(self.client.run(*targets, **options), self.GOOD if expected == "ok" else expected)

    def sign_with(self, name, *keys):
        self.repository.signers[name] = keys

    def change(self, name, **fields):
        self.repository.change[name] = lambda metadata: [setattr(metadata.signed, field, value) for field, value in fields.items()]

    def test_good(self):
        for _ in range(2):
            self.check("ok")
        self.repository.next("agent-stable", "snapshot", "timestamp")
        self.check("ok")
        self.check("not_published", "agent/beta.json")
        self.check("not_published", "packages/agent/stable/1.5.0/deeper/x.zip")

    def test_wrong_signatures(self):
        for name, keys in (("timestamp", ("other",)), ("timestamp", ()), ("snapshot", ("stable",)), ("targets", ("root-1",)),
                           ("targets", ("root-1", "online")), ("agent-stable", ("online",)), ("agent-stable", ("root-1", "root-2"))):
            with self.subTest(name, keys=keys):
                shutil.rmtree(self.directory / "state", ignore_errors=True)
                shutil.rmtree(self.directory / "repository")
                self.repository = Repository(self.directory / "repository")
                self.sign_with(name, *keys)
                self.repository.publish()
                self.check("metadata_invalid")

    def test_one_key_signs_twice(self):
        def double(data):
            document = json.loads(data)
            document["signatures"].append(dict(document["signatures"][0]))
            return json.dumps(document).encode()
        self.sign_with("targets", "root-1")
        self.repository.after["targets"] = double
        self.repository.change["snapshot"] = lambda metadata: metadata.signed.meta["targets.json"].__dict__.update(
            length=None, hashes={"sha256": hashlib.sha256((self.directory / "repository/metadata/1.targets.json").read_bytes()).hexdigest()})
        self.repository.publish()
        self.check("metadata_invalid")

    def test_old_state(self):
        old = self.directory / "old"
        shutil.copytree(self.directory / "repository", old)
        self.repository.next("agent-stable", "snapshot", "timestamp")
        self.check("ok")
        shutil.copy(old / "metadata/timestamp.json", self.directory / "repository/metadata/timestamp.json")
        self.check("metadata_rollback")

    def test_old_role_in_a_new_snapshot(self):
        self.repository.next("agent-stable", "snapshot", "timestamp")
        self.check("ok")
        self.repository.versions["agent-stable"] = 1
        self.repository.next("snapshot", "timestamp")
        self.check("metadata_rollback")

    def test_role_disappears(self):
        self.check("ok")
        self.repository.change["snapshot"] = lambda metadata: metadata.signed.meta.pop("agent-stable.json")
        self.repository.next("snapshot", "timestamp")
        self.check("metadata_rollback")

    def test_old_snapshot(self):
        self.repository.next("snapshot", "timestamp")
        self.check("ok")
        self.repository.versions["snapshot"] = 1
        self.repository.next("timestamp")
        self.check("metadata_rollback")

    def test_other_content_with_the_same_version(self):
        self.check("ok")
        self.repository.publish(NOW + timedelta(hours=1))
        self.check("metadata_rollback")

    def test_expiry(self):
        self.check("ok", now=NOW + timedelta(days=2))
        self.check("metadata_expired", now=NOW + timedelta(days=4))
        for name in ("root", "targets", "agent-stable", "snapshot"):
            with self.subTest(name):
                shutil.rmtree(self.directory / "repository")
                shutil.rmtree(self.directory / "state", ignore_errors=True)
                self.repository = Repository(self.directory / "repository")
                self.change(name, expires=NOW - timedelta(days=1))
                if name == "root":
                    self.repository.versions["root"] = 2
                self.repository.publish()
                self.check("metadata_expired")

    def test_changed_files(self):
        place = self.directory / "repository"
        package = next(place.glob("targets/packages/**/*.zip"))
        for path, data in ((package, b"other content of the packag"), (package, CONTENT + b"x"), (package, None),
                           (place / "metadata/1.agent-stable.json", None), (place / "metadata/1.snapshot.json", b"{}"),
                           (place / "metadata/timestamp.json", None), (place / "metadata/timestamp.json", b"[]"),
                           (place / "metadata/1.targets.json", b"x" * 100)):
            with self.subTest(path.name, data=data and data[:10]):
                original = path.read_bytes()
                path.unlink() if data is None else path.write_bytes(data)
                self.check("metadata_invalid")
                path.write_bytes(original)
                self.check("ok")

    def test_mixed_versions(self):
        self.repository.next("agent-stable", "snapshot", "timestamp")
        place = self.directory / "repository/metadata"
        shutil.copy(place / "1.agent-stable.json", place / "2.agent-stable.json")
        self.check("metadata_invalid")

    def test_wrong_type(self):
        place = self.directory / "repository/metadata"
        shutil.copy(place / "1.snapshot.json", place / "timestamp.json")  # signed by the same key
        self.check("metadata_invalid")

    def test_root_chain(self):
        self.check("ok")
        self.repository.root_keys = ("root-2", "root-3", "root-4")
        self.sign_with("root", "root-2", "root-3", "root-4")
        self.sign_with("targets", "root-3", "root-4")
        self.repository.next("root", "targets", "snapshot", "timestamp")
        self.check("ok")
        self.check("ok")
        root = json.loads((self.directory / "state/root.json").read_bytes())
        self.assertEqual(root["signed"]["version"], 2)

    def test_bad_roots(self):
        for keys, signers in ((("root-2", "root-3", "root-4"), ("root-3", "root-4")), (("root-4", "other", "stable-2"), ("root-4", "other")),
                              (("root-4", "other", "stable-2"), ("root-1", "root-2"))):
            with self.subTest(signers):
                shutil.rmtree(self.directory / "repository")
                self.repository = Repository(self.directory / "repository")
                self.repository.root_keys = keys
                self.sign_with("root", *signers)
                self.repository.next("root")
                self.check("metadata_invalid")

    def test_root_with_another_number(self):
        place = self.directory / "repository/metadata"
        self.repository.versions["root"] = 3
        self.repository.publish()
        shutil.move(place / "3.root.json", place / "2.root.json")
        self.check("metadata_rollback")

    def test_new_online_key_forgets_inflated_versions(self):
        """Whoever stole the online key can sign version 9999. After the key was replaced this must not block anything."""
        self.repository.versions.update(snapshot=9999, timestamp=9999)
        self.repository.publish()
        self.check("ok")
        self.repository.online = "other"
        self.sign_with("snapshot", "other")
        self.sign_with("timestamp", "other")
        self.repository.versions.update(snapshot=2, timestamp=2)
        self.repository.next("root", "targets")
        self.check("ok")

    def test_damaged_memory(self):
        self.check("ok")
        for name in ("root", "timestamp", "snapshot"):
            (self.directory / f"state/{name}.json").write_bytes(b"\0" * 50)
            self.check("ok")

    def test_consistent_snapshot_is_needed(self):
        self.repository.versions["root"] = 2
        self.change("root", consistent_snapshot=False)
        self.repository.publish()
        self.check("metadata_invalid")


@unittest.skipUnless(TOOL.exists(), "The C++ test program was not built.")
class ToolAttackTest(AttackTest):
    client_class = ToolClient

    def test_vectors(self):
        result = subprocess.run([TOOL, "vectors", ROOT / "updates/testdata/vectors.json"], capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertRegex(result.stdout, r"\d\d+ examples, 0 failures")


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class OpenSslAttackTest(AttackTest):
    """The Python client without the library cryptography, as on a managed server."""

    def setUp(self):
        super().setUp()
        replacement = mock.patch.object(ed25519, "Ed25519PublicKey", None)
        replacement.start()
        self.addCleanup(replacement.stop)

    def test_function(self):
        key, message = KEYS["stable"], b"message"
        signature = key.sign(message)
        self.assertTrue(ed25519.verify(raw("stable"), signature, message))
        for public, sig, text in ((raw("other"), signature, message), (raw("stable"), signature, b"other"), (raw("stable"), b"\0" * 64, message),
                                  (b"", signature, message), (raw("stable"), signature[:63], message), (b"\xff" * 32, signature, message)):
            self.assertFalse(ed25519.verify(public, sig, text))


if __name__ == "__main__":
    unittest.main()
