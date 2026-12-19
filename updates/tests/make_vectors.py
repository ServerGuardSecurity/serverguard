"""Writes updates/testdata/vectors.json: the same good and bad examples for Python, C++ and the agent.

    py updates/tests/make_vectors.py

The key is public on purpose and worth nothing.
"""

import base64
import hashlib
import io
import json
import stat
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "installer"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from sg_trust import archive, canonical, release as releases, schema  # noqa: E402

TARGET = ROOT / "updates/testdata/vectors.json"
STABLE, BETA, OTHER = (Ed25519PrivateKey.from_private_bytes(bytes([number]) * 32) for number in (1, 2, 3))
KEYS = releases.make_release_keys([STABLE.public_key().public_bytes_raw()], [BETA.public_key().public_bytes_raw()])
RELEASE_ID = "agent-core-1.5.0"


def example_release() -> dict:
    return {
        "release_id": RELEASE_ID, "product": "agent", "component": "core", "version": "1.5.0", "channel": "stable",
        "released_at": "2027-02-10T10:00:00Z", "source_commit": "a" * 40, "mandatory": False, "severity": "normal",
        "requires": {"updater": "1.0.0", "central": "1.8.0", "python": "3.10", "openssl": "3.0"}, "dependencies": [],
        "artifacts": [{"os": "linux", "os_versions": ["any"], "arch": "any",
                       "url": "packages/agent/stable/1.5.0/agent-core-1.5.0.zip", "size": 1000, "sha256": "b" * 64,
                       "unpacked_size": 2000, "file_count": 3}],
        "info": {"changelog": {"ru": ["Обновление из Central, \"кавычки\" и \\ черта."]}},
    }


def package(files: list[tuple], release_id: str = RELEASE_ID, listing: list | None = None, **changes) -> dict:
    """files: (name, data) or (name, data, external_attr). The listing is correct unless one is given."""
    buffer = io.BytesIO()
    if listing is None:
        listing = [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data, *_ in files]
    head = json.dumps({"schema": 1, "release_id": release_id, "files": listing}).encode()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data, *attributes in [(archive.LISTING, head), *files]:
            info = zipfile.ZipInfo("x", (1980, 1, 1, 0, 0, 0))
            info.filename = info.orig_filename = name  # past the corrections of zipfile
            info.compress_type, info.create_system = zipfile.ZIP_DEFLATED, 3
            info.external_attr = attributes[0] if attributes else (stat.S_IFREG | 0o644) << 16
            target.writestr(info, data)
    data = buffer.getvalue()
    return {"data": data, "artifact": {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "unpacked_size": len(head) + sum(len(item[1]) for item in files), "file_count": len(files) + 1} | changes}


def archives() -> list[dict]:
    good = [("sg_agent/__init__.py", b"VERSION = '1.5.0'\n"), ("serverguard_agent.py", b"pass\n")]
    ok = package(good)
    damaged = dict(ok, data=ok["data"][:-1] + bytes([ok["data"][-1] ^ 1]))
    broken = bytearray(ok["data"])
    broken[60] ^= 0xFF  # inside the first compressed file
    broken = {"data": bytes(broken), "artifact": ok["artifact"] | {"sha256": hashlib.sha256(broken).hexdigest()}}
    # The directory announces a small file, the compressed data holds a large one.
    bomb = package([("a", b"\0" * 5000)])
    small = bytearray(bomb["data"])
    for position in range(len(small) - 4):
        if small[position:position + 4] == (5000).to_bytes(4, "little"):
            small[position:position + 4] = (10).to_bytes(4, "little")
    bomb = {"data": bytes(small), "artifact": bomb["artifact"] | {
        "sha256": hashlib.sha256(small).hexdigest(), "unpacked_size": bomb["artifact"]["unpacked_size"] - 4990}}
    cases = [("good", ok, "ok"), ("one byte changed", damaged, "package_invalid"),
             ("damaged data, correct hash", broken, "archive_unsafe"),
             ("expands to more than announced", bomb, "archive_unsafe"),
             ("wrong file count", package(good, file_count=4), "archive_unsafe"),
             ("wrong unpacked size", package(good, unpacked_size=1), "archive_unsafe"),
             ("another release", package(good, "agent-core-1.4.0"), "archive_unsafe"),
             ("file not listed", package(good, listing=[]), "archive_unsafe"),
             ("listed file missing", package([], listing=[{"path": "a", "size": 1, "sha256": "0" * 64}]), "archive_unsafe"),
             ("wrong hash in listing", package([("a", b"x")], listing=[{"path": "a", "size": 1, "sha256": "0" * 64}]),
              "archive_unsafe"),
             ("symbolic link", package([("a", b"/etc/passwd", (stat.S_IFLNK | 0o777) << 16)]), "archive_unsafe"),
             ("device", package([("a", b"", (stat.S_IFCHR | 0o666) << 16)]), "archive_unsafe"),
             ("directory entry", package([("a/", b"", (stat.S_IFDIR | 0o755) << 16)]), "archive_unsafe"),
             ("same name in other case", package([("a.py", b"1"), ("A.py", b"2")]), "archive_unsafe"),
             ("directory in other case", package([("a/x", b"1"), ("A/y", b"2")]), "archive_unsafe"),
             ("file used as directory", package([("a", b"1"), ("a/b", b"2")]), "archive_unsafe")]
    for name in ("../a", "a/../../b", "/etc/a", "C:/a", "C:a", "..\\a", "a\\b", "a//b", "./a", "CON", "nul.txt", "a/LPT1.py",
                 "a.", "a ", " a", "a\0.py", "a:stream", "файл"):
        cases.append((f"name {name!r}", package([(name, b"x")]), "archive_unsafe"))
    return [{"name": name, "expect": expect, "artifact": case["artifact"],
             "data": base64.b64encode(case["data"]).decode()} for name, case, expect in cases]


def signatures() -> list[dict]:
    release = example_release()
    good = releases.sign(release, STABLE)
    plain = good | {"sig": base64.b64encode(STABLE.sign(canonical.dumps(release))).decode()}
    stolen = releases.sign(release, OTHER) | {"keyid": good["keyid"]}
    cases = [("good", release, good, "ok"),
             ("version changed", release | {"mandatory": True}, good, "release_signature_invalid"),
             ("beta key for stable", release, releases.sign(release, BETA), "release_signature_invalid"),
             ("unknown key", release, releases.sign(release, OTHER), "release_signature_invalid"),
             ("other key under a known id", release, stolen, "release_signature_invalid"),
             ("without the domain", release, plain, "release_signature_invalid"),
             ("development build", release | {"dev": True}, good, "manifest_invalid"),
             ("other algorithm", release, good | {"alg": "rsa"}, "manifest_invalid")]
    return [{"name": name, "release": item, "signature": signature, "expect": expect}
            for name, item, signature, expect in cases]


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode()


def documents() -> list[dict]:
    """In base64, so that the file itself stays valid for a strict parser."""
    good = ['{"b":1,"a":[true,false,null]}', '{ "я" : "\\u044f" , "a" : "\\"\\\\\\/" }', '[-5,9007199254740991]', '{"é":1,"z":2,"😀":3,"\uffee":4}']
    bad = ['{"a":1,"a":2}', '{"a":{"b":1,"b":1}}', '1.5', '1e3', 'NaN', '-Infinity', '9007199254740992', '-0', '1' * 5000,
           '"\\u0000"', '"\\n"', '"\\ud800"', '"\\u007f"', '[' * 40 + ']' * 40, '[' * 100000, '{"a":1} x', '', '{\'a\':1}', '01']
    return [{"json": encode(text.encode()), "canonical": encode(canonical.dumps(canonical.loads(text.encode())))} for text in good] \
        + [{"json": encode(text.encode()), "canonical": None} for text in bad if len(text) < 10000]


def make() -> bytes:
    key = releases.key_id(STABLE.public_key().public_bytes_raw())
    vectors = {
        "comment": "Written by updates/tests/make_vectors.py. The keys are public and worth nothing.",
        "release_keys": KEYS, "key_id": key, "domain": releases.DOMAIN.decode().strip(),
        "signed_bytes": base64.b64encode(releases.signed_bytes(example_release())).decode(),
        "documents": documents(), "signatures": signatures(), "release_id": RELEASE_ID, "archives": archives(),
        "versions_ascending": ["0.0.1", "0.9.0", "0.10.0", "1.0.0-beta.2", "1.0.0-beta.10", "1.0.0", "1.0.1-beta.1", "1.0.1", "2.0.0"],
        "versions_invalid": [encode(text.encode()) for text in ["1.0", "1.0.0.0", "01.0.0", "1.0.0-beta", "1.0.0-beta.0", "1.0.0-rc.1", "v1.0.0", "1.0.0 ", "1.0.0\n",
                             "", "١.0.0", "1.0.9999999999"]],
        "ranges": [[">=1.0.0,<2.0.0", "1.0.0", True], [">=1.0.0,<2.0.0", "2.0.0", False], [">=1.0.0,<2.0.0", "1.0.0-beta.1", False],
                   [">=1.5.0,<1.5.1", "1.5.0", True]],
        "ranges_invalid": ["*", ">=1.0.0", "<2.0.0", ">=2.0.0,<1.0.0", ">=1.0.0,<1.0.0", ">1.0.0,<2.0.0", ">=1.0.0, <2.0.0", "^1.0.0"],
    }
    schema.check_release(example_release())
    return (json.dumps(vectors, ensure_ascii=True, indent=1) + "\n").encode()


if __name__ == "__main__":
    TARGET.write_bytes(make())
    print(f"{TARGET}: {TARGET.stat().st_size} bytes")
