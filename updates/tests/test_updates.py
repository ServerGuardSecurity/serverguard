"""Tests of releases, packages and signatures. No network, no server, no real key.

    py -m unittest discover -s updates/tests
"""

import base64
import contextlib
import copy
import io
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / name) for name in ("installer", "updates/build", "updates/signing", "updates/tests")]

import build_release
import layouts
import make_vectors
import sg_sign
from sg_trust import TrustError, archive, bundle, canonical, release as releases, roles, schema, versions

VECTORS = json.loads(make_vectors.TARGET.read_text(encoding="utf-8"))
PASSPHRASE = "only for this test, worth nothing"


class Case(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()

    @contextlib.contextmanager
    def refused(self, code, text=""):
        with self.assertRaises(TrustError) as caught:
            yield
        self.assertEqual(caught.exception.code, code, caught.exception)
        self.assertIn(text, caught.exception.detail)


class VectorTest(Case):
    """The C++ and agent implementations will have to pass exactly these cases."""

    def test_documents(self):
        for case in VECTORS["documents"]:
            data = base64.b64decode(case["json"])
            with self.subTest(data[:40]):
                if case["canonical"] is None:
                    with self.refused("manifest_invalid"):
                        canonical.loads(data)
                else:
                    self.assertEqual(canonical.dumps(canonical.loads(data)), base64.b64decode(case["canonical"]))
        with self.refused("manifest_invalid"):
            canonical.loads(b"[" * 100000)
        with self.refused("manifest_invalid"):
            canonical.loads(b'"\xff"')

    def test_signatures(self):
        self.assertEqual(base64.b64decode(VECTORS["signed_bytes"]), releases.signed_bytes(make_vectors.example_release()))
        for case in VECTORS["signatures"]:
            with self.subTest(case["name"]):
                context = contextlib.nullcontext() if case["expect"] == "ok" else self.refused(case["expect"])
                with context:
                    releases.verify(case["release"], case["signature"], VECTORS["release_keys"])

    def test_archives(self):
        path = self.directory / "package.zip"
        for number, case in enumerate(VECTORS["archives"]):
            with self.subTest(case["name"]):
                path.write_bytes(base64.b64decode(case["data"]))
                target = self.directory / str(number)
                if case["expect"] == "ok":
                    archive.read(path, case["artifact"], VECTORS["release_id"], target)
                    self.assertEqual((target / "serverguard_agent.py").read_bytes(), b"pass\n")
                else:
                    with self.refused(case["expect"]):
                        archive.read(path, case["artifact"], VECTORS["release_id"], target)
                    self.assertFalse(target.exists())
        self.assertEqual({item.name for item in self.directory.iterdir()}, {"package.zip", "0"})

    def test_versions(self):
        parsed = [versions.parse(text) for text in VECTORS["versions_ascending"]]
        self.assertEqual(parsed, sorted(set(parsed)))
        for text in VECTORS["versions_invalid"]:
            with self.subTest(text), self.refused("manifest_invalid"):
                versions.parse(base64.b64decode(text).decode())
        for text, version, expected in VECTORS["ranges"]:
            self.assertEqual(versions.in_range(version, text), expected, (text, version))
        for text in VECTORS["ranges_invalid"]:
            with self.subTest(text), self.refused("manifest_invalid"):
                versions.parse_range(text)

    def test_vectors_contain_the_current_cases(self):
        current = json.loads(make_vectors.make())
        for name in ("signatures", "archives"):
            self.assertEqual([case["name"] for case in current[name]], [case["name"] for case in VECTORS[name]])
        for name in ("documents", "signed_bytes", "release_keys", "versions_invalid", "ranges"):
            self.assertEqual(current[name], VECTORS[name])


class SchemaTest(Case):
    def test_every_field_is_needed_and_no_other_is_allowed(self):
        good = make_vectors.example_release()
        schema.check_release(good)
        for field in good:
            with self.subTest(field), self.refused("manifest_invalid"):
                schema.check_release({name: value for name, value in good.items() if name != field})
        with self.refused("manifest_invalid", "unknown fields: command"):
            schema.check_release(good | {"command": "rm -rf /"})

    def test_bad_values(self):
        artifact = {"url": ["https://evil.example/a.zip", "packages/agent/stable/1.5.0/../a.zip", "/a.zip",
                            "packages/agent/beta/1.5.0/a.zip", "packages/agent/stable/1.5.0/b/a.zip"],
                    "size": [0, -1, "1", True, schema.MAX_PACKAGE + 1], "sha256": ["B" * 64, "b" * 63, "b" * 64 + "\n"],
                    "os": ["macos"], "os_versions": [[], ["any", "any"], ["any; reboot"]], "script": ["x"], "os_min": ["10.0"]}
        top = {"version": ["1.5.0-beta.1", "1.5"], "channel": ["beta", "dev"], "product": ["desktop", "x", []],
               "component": ["api", "module:../x", "module:"], "release_id": ["agent-core-1.5.1"], "mandatory": [1, "no"],
               "released_at": ["2027-02-30T10:00:00Z", "2027-02-10"], "source_commit": ["main"],
               "requires": [{"kernel": "6.0"}, {"python": "3.x"}], "artifacts": [[]],
               "dependencies": [[{"component": "core", "range": ">=1.0.0,<2.0.0"}]],
               "info": [{}, {"changelog": {}}, {"changelog": {"ru": "text"}}],
               "migration": [{"schema_from": ["1.0.0"], "schema_to": "1.1.0", "class": "none", "expected_minutes": 1}]}
        for field, values in top.items():
            for value in values:
                with self.subTest(field=field, value=value), self.refused("manifest_invalid"):
                    schema.check_release(make_vectors.example_release() | {field: value})
        for field, values in artifact.items():
            for value in values:
                release = make_vectors.example_release()
                release["artifacts"][0][field] = value
                with self.subTest(artifact=field, value=value), self.refused("manifest_invalid"):
                    schema.check_release(release)

    def test_manifest(self):
        release = make_vectors.example_release()
        manifest = {"schema": 1, "product": "agent", "channel": "stable", "manifest_version": 1, "revoked": [], "releases": [
            {"release": release, "signature": releases.sign(release, make_vectors.STABLE), "published_at": "2027-02-11T00:00:00Z"}]}
        schema.check_manifest(manifest, "agent", "stable")
        self.assertEqual(releases.find(manifest, release["release_id"], make_vectors.KEYS), release)
        for product, channel in (("desktop", "stable"), ("agent", "beta")):
            with self.refused("manifest_invalid", "another stream"):
                schema.check_manifest(manifest, product, channel)
        for change in ({"schema": 2}, {"schema": True}, {"manifest_version": 0}, {"releases": manifest["releases"] * 2}, {"x": 1}):
            with self.subTest(change), self.refused("manifest_invalid"):
                schema.check_manifest(manifest | change, "agent", "stable")
        revoked = manifest | {"revoked": [{"release_id": release["release_id"], "reason": "x", "revoked_at": "2027-02-12T00:00:00Z"}]}
        schema.check_manifest(revoked, "agent", "stable")
        with self.refused("release_revoked"):
            releases.find(revoked, release["release_id"], make_vectors.KEYS)

    def test_decisions(self):
        releases.check_upgrade("1.5.0", "1.4.0", "1.4.0")
        releases.check_upgrade("1.5.0", "1.5.0-beta.3")
        for installed, floor in (("1.5.0", None), ("1.4.0", "1.5.0"), ("1.4.0", "1.6.0"), ("2.0.0", None)):
            with self.subTest(installed=installed, floor=floor), self.refused("downgrade"):
                releases.check_upgrade("1.5.0", installed, floor)
        release = make_vectors.example_release()
        present = {"updater": "1.0.0", "central": "1.8.0", "python": "3.10.12", "openssl": "3.0.2"}
        releases.check_requirements(release, present)
        for name, value in (("python", "3.9.18"), ("central", "1.8.0-beta.1"), ("openssl", "1.1.1")):
            with self.subTest(name), self.refused("incompatible", name):
                releases.check_requirements(release, present | {name: value})
        with self.refused("incompatible", "unknown"):
            releases.check_requirements(release, {})
        release["dependencies"] = [{"component": "module:telemetry", "range": ">=1.0.0,<2.0.0"}]
        releases.check_dependencies(release, {"module:telemetry": "1.3.0"})
        with self.refused("dependency_missing"):
            releases.check_dependencies(release, {})
        with self.refused("incompatible"):
            releases.check_dependencies(release, {"module:telemetry": "2.0.0"})


class BuildCase(Case):
    """A small repository of its own with the real agent in it."""

    def setUp(self):
        super().setUp()
        self.root = self.directory / "repository"
        shutil.copytree(ROOT / "installer/sg_agent", self.root / "installer/sg_agent", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ROOT / "installer/serverguard_agent.py", self.root / "installer")
        shutil.copy(ROOT / ".gitattributes", self.root)
        self.git("init", "--quiet")
        self.set_version("1.5.0-beta.1")

    def git(self, *arguments):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
                        "-c", "tag.gpgsign=false", *arguments], cwd=self.root, check=True, capture_output=True)

    def set_version(self, version, in_source=None, tag=True, extra=""):
        self.write("installer/sg_agent/__init__.py", f'"""Agent."""\n\nVERSION = "{in_source or version}"\n{extra}')
        self.write("versions.toml", f"""
[agent.core]
version = "{version}"
severity = "normal"
mandatory = false
requires = {{ updater = "1.0.0", python = "3.10" }}
platforms = [{{ os = "linux", os_versions = ["any"], arch = "any" }}]
changelog = ["Первая строка."]

[agent.module."security.users"]
version = "1.1.0"
severity = "normal"
mandatory = false
requires = {{ updater = "1.0.0" }}
dependencies = {{ core = ">=1.5.0,<2.0.0" }}
state_reversible = true
platforms = [{{ os = "linux", os_versions = ["any"], arch = "any" }}]
changelog = ["Модуль."]
""")
        self.git("add", "--all")
        self.git("commit", "--quiet", "-m", version)
        if tag:
            self.git("tag", f"agent-v{version}")

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8", newline="\n")

    def build(self, component="agent.core", tag=None, out="dist", **options):
        values = {"dev": tag is None, "qt": None, "mingw": None, "wheels": None} | options
        with contextlib.redirect_stderr(io.StringIO()):
            return build_release.build(types.SimpleNamespace(component=component, tag=tag, out=str(self.directory / out), **values), self.root)


class BuildTest(BuildCase):
    def test_same_tag_gives_the_same_bytes(self):
        first = self.build(tag="agent-v1.5.0-beta.1", out="first")
        # Neither the working directory nor the git settings may have an influence.
        self.write("installer/sg_agent/core/cli.py", "broken")
        self.write("installer/sg_agent/core/new.py", "new")
        self.git("config", "core.autocrlf", "true")
        second = self.build(tag="agent-v1.5.0-beta.1", out="second")
        self.assertEqual([path.name for path in first.iterdir()], [path.name for path in second.iterdir()])
        for path in first.iterdir():
            self.assertEqual(path.read_bytes(), (second / path.name).read_bytes(), path.name)
        release, content = bundle.check(first)
        files = next(iter(content.values()))
        self.assertIn("sg_agent/modules/security/users.py", files)
        self.assertNotIn("sg_agent/core/new.py", files)
        self.assertEqual((release["channel"], release["version"]), ("beta", "1.5.0-beta.1"))

    def test_refusals(self):
        with self.refused("build_refused", "agent-v1.5.0-beta.1"):
            self.git("tag", "agent-v9.9.9")
            self.build(tag="agent-v9.9.9")
        with self.refused("build_refused"):
            self.build(tag="agent-v1.0.0")
        with self.refused("build_refused", "cannot be built yet"):
            self.build("desktop.launcher", tag="agent-v1.5.0-beta.1")
        self.set_version("1.5.0", in_source="1.4.0")
        with self.refused("build_refused", "says 1.4.0"):
            self.build(tag="agent-v1.5.0")
        self.assertFalse((self.directory / "dist").exists())

    def test_release_is_not_overwritten(self):
        self.build(tag="agent-v1.5.0-beta.1")
        with self.refused("build_refused", "already exists"):
            self.build(tag="agent-v1.5.0-beta.1")

    def test_development_build_cannot_be_signed(self):
        with self.refused("manifest_invalid", "dev"):
            bundle.check(self.build())

    def test_module(self):
        with self.refused("build_refused", "separately versioned"):
            self.build("agent.module.security.users")
        for path in layouts.agent_modules(self.root).values():
            path.write_text(path.read_text(encoding="utf-8").replace('VERSION = "1.0.0"', 'VERSION = "1.1.0"'), encoding="utf-8", newline="\n")
        self.set_version("1.5.0", extra="MODULE_API = 1\n")
        self.git("tag", "agent-module-security.users-v1.1.0")
        release, content = bundle.check(self.build("agent.module.security.users", tag="agent-module-security.users-v1.1.0"))
        self.assertEqual(list(next(iter(content.values()))), ["sg_agent/modules/security/users.py"])
        self.assertEqual(release["module"], {"name": "security.users", "module_api": 1, "state_reversible": True})
        core, _ = bundle.check(self.build(tag="agent-v1.5.0"))
        self.assertEqual(set(core["provides"]["modules"]), set(layouts.agent_modules(self.root)))

    def test_real_versions_match_the_sources(self):
        import tomllib
        table = tomllib.loads((ROOT / "versions.toml").read_text(encoding="utf-8"))
        options = types.SimpleNamespace(dev=True, wheels=None, qt=None, mingw=None)
        layouts.agent_core(ROOT, table["agent"]["core"], {}, options, self.directory)
        files = layouts.central(ROOT, table["central"]["api"], {"os_versions": ["24.04"]}, options, self.directory)
        self.assertTrue({"app/server.py", "app/migrate.py", "app/rollback_1.7.0.sql", "modules/postgresql/schema.sql"} <= files.keys())
        self.assertFalse([path for path, data in files.items() if path.endswith((".py", ".sql", ".sh")) and b"\r\n" in data])
        options.dev = False
        with self.refused("build_refused", "requirements.lock"):
            layouts.central(ROOT, table["central"]["api"], {"os_versions": ["24.04"]}, options, self.directory)
        # Version is checked before the long build starts.
        with self.refused("build_refused", "--qt"):
            layouts.desktop(ROOT, table["desktop"]["app"], {}, options, self.directory)

    def test_wheels(self):
        import hashlib
        data = {"wheels/Argon2_cffi-25.1.0-py3-none-any.whl": b"one"}
        lock = f"# comment\nargon2-cffi==25.1.0 \\\n    --hash=sha256:{hashlib.sha256(b'one').hexdigest()}\n"
        layouts.check_wheels(lock, data)
        for bad_lock, wheels in ((lock, {}), (lock, {next(iter(data)): b"two"}), ("argon2-cffi==25.1.0\n", data), ("argon2-cffi>=25\n", data),
                                 (lock, data | {"wheels/evil-1.0-py3-none-any.whl": b"x"}), (lock, data | {"wheels/setup.py": b"x"})):
            with self.subTest(wheels=list(wheels)), self.refused("build_refused"):
                layouts.check_wheels(bad_lock, wheels)


class SignTest(BuildCase):
    def setUp(self):
        super().setUp()
        self.keys = self.directory / "keys"
        for name in ("root-1", "root-2", "root-3", "online", "stable", "beta-release"):
            self.assertEqual(self.run_tool("keygen", name, "--out", self.keys)[0], 0)
        self.trust = self.directory / "trust"
        self.assertEqual(self.init(self.trust)[0], 0)
        for name in ("root-1", "root-3"):
            code, output = self.run_tool("root", self.trust, "--key", self.keys / f"{name}.key.pem", answer="root 1")
            self.assertEqual(code, 0, output)

    def init(self, out, *more, beta="beta-release", online="online", root=("root-1", "root-2", "root-3")):
        keys = [item for name in root for item in ("--root", self.keys / f"{name}.pub.json")]
        return self.run_tool("init", *keys, "--online", self.keys / f"{online}.pub.json", "--stable", self.keys / "stable.pub.json",
                             "--beta", self.keys / f"{beta}.pub.json", "--url", "https://updates.example/", "--out", out, *more)

    def run_tool(self, *arguments, passphrase=PASSPHRASE, answer=""):
        output = io.StringIO()
        with mock.patch("getpass.getpass", return_value=passphrase), mock.patch("builtins.input", return_value=answer), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = sg_sign.main([str(argument) for argument in arguments])
        return code, output.getvalue()

    def sign(self, directory, key, *more, answer=None, **options):
        release_id = json.loads((directory / "release.json").read_text("utf-8"))["release_id"]
        return self.run_tool("release", directory, "--key", self.keys / f"{key}.key.pem", "--trust", self.trust, *more,
                             answer=release_id if answer is None else answer, **options)

    def assert_refused(self, result, text):
        self.assertEqual(result[0], 1, result[1])
        self.assertIn(text, result[1])

    def test_keys(self):
        text = (self.keys / "stable.key.pem").read_text()
        self.assertIn("BEGIN ENCRYPTED PRIVATE KEY", text)
        self.assert_refused(self.run_tool("keygen", "stable", "--out", self.keys), "already a key")
        self.assert_refused(self.run_tool("keygen", "other", "--out", self.keys, passphrase="short"), "too short")
        self.assert_refused(self.run_tool("keygen", "other", "--out", self.root / "keys"), "git repository")
        self.assertFalse((self.root / "keys").exists())
        self.assert_refused(self.init(self.directory / "t", beta="stable"), "share a key")
        self.assert_refused(self.init(self.directory / "t", root=("root-1", "root-2", "root-2")), "Three different")

    def sign_root(self, place, name, number=1):
        return self.run_tool("root", place, "--key", self.keys / f"{name}.key.pem", answer=f"root {number}")

    def test_root_signatures(self):
        place = self.directory / "unsigned"
        self.assertEqual(self.init(place, online="beta-release")[0], 0)
        with self.refused("metadata_invalid", "not signed"):
            roles.load_trust(place)
        self.assert_refused(self.sign_root(place, "stable"), "not a root key")
        for name in ("root-1", "root-1"):
            self.assertEqual(self.sign_root(place, name)[0], 0)
        with self.refused("metadata_invalid", "not signed"):  # one key twice is one key
            roles.load_trust(place)
        self.assertEqual(self.sign_root(place, "root-2")[0], 0)
        with self.refused("metadata_invalid", "online key must not sign"):
            roles.load_trust(place)

    def test_next_root(self):
        place = self.directory / "next"
        code, output = self.init(place, "--previous", self.trust)
        self.assertEqual(code, 0, output)
        for name in ("root-2", "root-3"):
            self.assertEqual(self.sign_root(place, name, 2)[0], 0)
        trust = roles.load_trust(place)
        self.assertEqual((trust.root.signed.version, trust.targets.signed.version), (2, 2))
        self.assertEqual(canonical.loads(trust.files[roles.ENDPOINTS])["serial"], 2)
        self.assertTrue((place / "1.root.json").is_file())
        (place / roles.ENDPOINTS).write_text('{"schema":1,"serial":9,"api_base_urls":["https://evil.example/"]}')
        with self.refused("metadata_invalid", "another content"):
            roles.load_trust(place)

    def test_from_beta_to_stable(self):
        beta = self.build(tag="agent-v1.5.0-beta.1")
        self.assert_refused(self.sign(beta, "stable"), "release_signature_invalid")
        self.assert_refused(self.sign(beta, "beta-release", answer="yes"), "Not confirmed")
        self.assert_refused(self.sign(beta, "beta-release", passphrase="x" * 20), "passphrase is wrong")
        self.assertFalse((beta / bundle.SIGNATURE).exists())
        self.assertEqual(self.sign(beta, "beta-release")[0], 0)
        self.assert_refused(self.sign(beta, "beta-release"), "already signed")

        self.write("installer/sg_agent/core/events.py", "# changed after the beta\n")
        self.set_version("1.5.0")
        stable = self.build(tag="agent-v1.5.0")
        self.assert_refused(self.sign(stable, "stable"), "--without-beta")
        self.assert_refused(self.sign(stable, "beta-release", "--beta", beta), "release_signature_invalid")
        code, output = self.sign(stable, "stable", "--beta", beta, "--repo", self.root)
        self.assertEqual(code, 0, output)
        self.assertIn("2 of 18 files differ", output)
        self.assertIn("changed sg_agent/core/events.py", output)
        self.assertIn("+# changed after the beta", output)
        self.assertEqual(self.run_tool("verify", stable, "--trust", self.trust)[0], 0)

        package = stable / "agent-core-1.5.0.zip"
        data = bytearray(package.read_bytes())
        data[100] ^= 1
        package.write_bytes(data)
        self.assert_refused(self.run_tool("verify", stable, "--trust", self.trust), "package_invalid")

    def test_changed_release_and_foreign_files(self):
        beta = self.build(tag="agent-v1.5.0-beta.1")
        self.assertEqual(self.sign(beta, "beta-release")[0], 0)
        (beta / "extra.exe").write_bytes(b"x")
        self.assert_refused(self.run_tool("verify", beta, "--trust", self.trust), "Unexpected files")
        (beta / "extra.exe").unlink()
        release = json.loads((beta / "release.json").read_text("utf-8"))
        changed = copy.deepcopy(release) | {"severity": "security"}
        (beta / "release.json").write_text(json.dumps(changed), "utf-8")
        self.assert_refused(self.run_tool("verify", beta, "--trust", self.trust), "release_signature_invalid")

    def test_openssl_accepts_the_signature(self):
        """The agent verifies with the openssl program instead of a library."""
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl is not installed")
        release = make_vectors.example_release()
        signature = releases.sign(release, make_vectors.STABLE)
        from cryptography.hazmat.primitives import serialization
        (self.directory / "key.pem").write_bytes(make_vectors.STABLE.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        (self.directory / "sig").write_bytes(base64.b64decode(signature["sig"]))
        for data, code in ((releases.signed_bytes(release), 0), (releases.signed_bytes(release | {"mandatory": True}), 1)):
            (self.directory / "data").write_bytes(data)
            result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", "key.pem", "-rawin", "-in", "data",
                                     "-sigfile", "sig"], cwd=self.directory, capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr)


if __name__ == "__main__":
    unittest.main()
