"""TUF client for Central and the agent. The same profile and steps as updates/desktop/core.cpp:
Ed25519, consistent snapshots, one level of terminating delegations.
"""

import hashlib
import os
from pathlib import Path
from typing import Callable

from . import TrustError, canonical, ed25519, release as releases, schema

ROOT_LIMIT, TIMESTAMP_LIMIT, METADATA_LIMIT = 512 * 1024, 16 * 1024, 5 * 1024 * 1024

# Returns None when the file does not exist. Raises OSError or TrustError when the source is out of order.
Fetch = Callable[[str, int], "bytes | None"]


def _bad(text: str):
    raise TrustError("metadata_invalid", text)


def directory_source(directory: Path) -> Fetch:
    def fetch(path: str, limit: int) -> bytes | None:
        try:
            with open(directory.joinpath(*path.split("/")), "rb") as source:
                data = source.read(limit + 1)
        except FileNotFoundError:
            return None
        if len(data) > limit:
            _bad(f"{path} is larger than announced.")
        return data
    return fetch


def _open(data: bytes, kind: str) -> dict:
    try:
        document = canonical.loads(data, METADATA_LIMIT)
        signed = document["signed"]
        if signed["_type"] != kind or type(signed["version"]) is not int or signed["version"] < 1 or not signed["spec_version"].startswith("1."):
            raise ValueError
        schema._time(signed["expires"], "expires")
        if not isinstance(document["signatures"], list):
            raise ValueError
        return document
    except (TrustError, KeyError, TypeError, ValueError, AttributeError) as error:
        _bad(f"Damaged {kind} metadata: {error}")


def _verify(keys: dict, role: dict, document: dict, name: str) -> None:
    message, good = canonical.dumps(document["signed"]), set()
    try:
        for signature in document["signatures"]:
            keyid, key = signature["keyid"], keys.get(signature["keyid"])
            if key is None or keyid not in role["keyids"] or keyid in good or (key["keytype"], key["scheme"]) != ("ed25519", "ed25519"):
                continue
            public = bytes.fromhex(key["keyval"]["public"])
            # The identifier is computed, so one key under two names still counts once.
            if releases.key_id(public) == keyid and ed25519.verify(public, bytes.fromhex(signature["sig"]), message):
                good.add(keyid)
        threshold = role["threshold"]
    except (KeyError, TypeError, ValueError):
        _bad(f"Damaged signatures of {name}.")
    if type(threshold) is not int or threshold < 1 or len(good) < threshold:
        _bad(f"{name} is not signed by its keys.")


def _check_content(meta: dict, data: bytes, name: str) -> None:
    if meta.get("length", len(data)) != len(data) or hashlib.sha256(data).hexdigest() != meta["hashes"]["sha256"]:
        _bad(f"{name} has another content than signed.")


def _matches(path: str, pattern: str) -> bool:
    parts, patterns = path.split("/"), pattern.split("/")
    return len(parts) == len(patterns) and all(wanted in ("*", part) for part, wanted in zip(parts, patterns))


class TufClient:
    def __init__(self, directory: Path, fetch: Fetch, first_root: bytes, now: str):
        """directory keeps what is trusted. now: "2027-01-31T12:00:00Z"."""
        self.directory, self.fetch, self.now = directory, fetch, now
        self.root = _open(first_root, "root")["signed"]
        saved = self._load("root", self.root)
        if saved and saved["version"] >= self.root["version"]:
            self.root = saved
        self.timestamp = self.snapshot = self.targets = None
        self.roles: dict[str, dict] = {}

    # --- what is remembered -------------------------------------------------

    def _load(self, name: str, root: dict) -> dict | None:
        """A damaged file counts as missing: it must not lock the machine out."""
        path = self.directory / f"{name}.json"
        if not path.is_file():
            return None
        try:
            document = _open(path.read_bytes(), name)
            signer = document["signed"] if name == "root" else root
            _verify(signer["keys"], signer["roles"][name], document, name)
            return document["signed"]
        except (TrustError, KeyError):
            path.unlink()
            return None

    def _save(self, name: str, data: bytes) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        temporary = self.directory / f"{name}.json.new"
        with open(temporary, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, self.directory / f"{name}.json")

    # --- the steps of the specification -------------------------------------

    def refresh(self) -> None:
        try:
            self._update_root()
            self._update_timestamp()
            self._update_snapshot()
            self.targets = self._load_role("targets", self.root["keys"], self.root["roles"]["targets"])
            self.roles = {}
        except (KeyError, TypeError, AttributeError) as error:
            _bad(f"Incomplete metadata: {error!r}")

    def _check_expiry(self, signed: dict, name: str) -> None:
        if signed["expires"] <= self.now:
            raise TrustError("metadata_expired", f"{name} expired on {signed['expires']}.")

    def _update_root(self) -> None:
        before = self.root
        for _ in range(256):
            number = self.root["version"] + 1
            data = self.fetch(f"metadata/{number}.root.json", ROOT_LIMIT)
            if data is None:
                break
            document = _open(data, "root")
            new = document["signed"]
            _verify(self.root["keys"], self.root["roles"]["root"], document, "root")
            _verify(new["keys"], new["roles"]["root"], document, "root")
            if new["version"] != number:
                raise TrustError("metadata_rollback", "A root has another version than its name.")
            self.root = new
            self._save("root", data)
        self._check_expiry(self.root, "root")
        if self.root.get("consistent_snapshot") is not True:
            _bad("root does not use consistent snapshots.")
        # After a change of these keys old versions say nothing: an attacker may have signed very high ones.
        if any(before["roles"][name] != self.root["roles"][name] for name in ("timestamp", "snapshot")):
            for name in ("timestamp", "snapshot"):
                (self.directory / f"{name}.json").unlink(missing_ok=True)

    def _update_timestamp(self) -> None:
        old = self._load("timestamp", self.root)
        data = self.fetch("metadata/timestamp.json", TIMESTAMP_LIMIT)
        if data is None:
            _bad("timestamp.json is missing.")
        document = _open(data, "timestamp")
        _verify(self.root["keys"], self.root["roles"]["timestamp"], document, "timestamp")
        new = document["signed"]
        if old and (new["version"] < old["version"] or (new["version"] == old["version"] and new != old)
                    or new["meta"]["snapshot.json"]["version"] < old["meta"]["snapshot.json"]["version"]):
            raise TrustError("metadata_rollback", "The server offers an older state than it did before.")
        self._check_expiry(new, "timestamp")
        self.timestamp = new
        self._save("timestamp", data)

    def _update_snapshot(self) -> None:
        old, meta = self._load("snapshot", self.root), self.timestamp["meta"]["snapshot.json"]
        data = self.fetch(f"metadata/{int(meta['version'])}.snapshot.json", METADATA_LIMIT)
        if data is None:
            _bad("The snapshot is missing.")
        _check_content(meta, data, "snapshot")
        document = _open(data, "snapshot")
        _verify(self.root["keys"], self.root["roles"]["snapshot"], document, "snapshot")
        new = document["signed"]
        if new["version"] != meta["version"]:
            _bad("The snapshot has another version than announced.")
        for name, item in (old["meta"] if old else {}).items():
            if name not in new["meta"] or new["meta"][name]["version"] < item["version"]:
                raise TrustError("metadata_rollback", f"{name} went back to an older version.")
        self._check_expiry(new, "snapshot")
        self.snapshot = new
        self._save("snapshot", data)

    def _load_role(self, name: str, keys: dict, role: dict) -> dict:
        meta = self.snapshot["meta"][f"{name}.json"]
        data = self.fetch(f"metadata/{int(meta['version'])}.{name}.json", METADATA_LIMIT)
        if data is None:
            _bad(f"{name} is missing.")
        _check_content(meta, data, name)
        document = _open(data, "targets")
        _verify(keys, role, document, name)
        if document["signed"]["version"] != meta["version"]:
            _bad(f"{name} has another version than announced.")
        self._check_expiry(document["signed"], name)
        return document["signed"]

    # --- files --------------------------------------------------------------

    def _find(self, path: str) -> dict:
        found = self.targets["targets"].get(path)
        if found is not None:
            return found
        delegations = self.targets.get("delegations") or {"roles": []}
        for role in delegations["roles"]:
            if any(_matches(path, pattern) for pattern in role["paths"]):
                name = role["name"]
                if f"{name}.json" in self.snapshot["meta"]:  # otherwise nothing was published in this stream yet
                    if name not in self.roles:
                        self.roles[name] = self._load_role(name, delegations["keys"], role)
                    if path in self.roles[name]["targets"]:
                        return self.roles[name]["targets"][path]
                break  # every delegation is terminating
        raise TrustError("not_published", f"{path} is not published.")

    def location(self, path: str) -> str:
        folder, _, name = path.rpartition("/")
        return f"targets/{folder}/{self._find(path)['hashes']['sha256']}.{name}"

    def target(self, path: str) -> bytes:
        try:
            found = self._find(path)
            if type(found["length"]) is not int or not 0 <= found["length"] <= schema.MAX_PACKAGE:
                _bad(f"{path} is too large.")
            data = self.fetch(self.location(path), found["length"])
            if data is None:
                _bad(f"{path} is missing on the server.")
            _check_content(found, data, path)
            return data
        except (KeyError, TypeError, AttributeError) as error:
            _bad(f"Incomplete metadata: {error!r}")


def load_manifest(client: TufClient, product: str, channel: str) -> tuple[dict, dict]:
    """The checked manifest of one stream and the keys of releases."""
    keys = canonical.loads(client.target("trust/release-keys.json"))
    manifest = canonical.loads(client.target(f"{product}/{channel}.json"))
    schema.check_manifest(manifest, product, channel)
    return manifest, keys
