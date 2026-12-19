"""The TUF roles of ServerGuard. Needs python-tuf.

root and targets are signed offline by two of three root keys. targets hands
every stream to a role of its own: the stable ones to the offline key "stable",
the beta ones to the key of the Update Controller, which also signs snapshot
and timestamp. Roles signed by the Controller cannot smuggle in a release:
every release carries a signature of its own.
"""

import base64
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import (DelegatedRole, Delegations, Metadata, MetaFile, Role, Root, Snapshot, TargetFile, Targets,
                              Timestamp)

from . import TrustError, canonical, release as releases, schema

STREAMS = {f"{product}-{channel}": (product, channel) for product in schema.COMPONENTS for channel in schema.CHANNELS}
RELEASE_KEYS, ENDPOINTS = "trust/release-keys.json", "trust/endpoints.json"
ROOT_THRESHOLD = 2
LIFETIME = {"root": 365, "targets": 365, "stable": 180, "beta": 30, "snapshot": 14, "timestamp": 3}


def public_key(raw: bytes) -> SSlibKey:
    return SSlibKey(releases.key_id(raw), "ed25519", "ed25519", {"public": raw.hex()})


def signer(key: Ed25519PrivateKey) -> CryptoSigner:
    return CryptoSigner(key, public_key(key.public_key().public_bytes_raw()))


def expiry(kind: str, now: datetime) -> datetime:
    return (now + timedelta(days=LIFETIME[kind])).replace(microsecond=0)


def manifest_path(stream: str) -> str:
    return "/".join(STREAMS[stream]) + ".json"


def parse(data: bytes, kind: type) -> Metadata:
    try:
        metadata = Metadata.from_bytes(data)
    except Exception as error:  # python-tuf lets errors of every kind through
        raise TrustError("metadata_invalid", f"Damaged metadata: {type(error).__name__}.") from None
    if not isinstance(metadata.signed, kind):
        raise TrustError("metadata_invalid", f"This is not {kind.__name__.lower()} metadata.")
    return metadata


def verify(parent: Metadata, name: str, metadata: Metadata) -> None:
    try:
        parent.signed.verify_delegate(name, metadata.signed_bytes, metadata.signatures)
    except (RepositoryError, ValueError) as error:
        raise TrustError("metadata_invalid", f"{name} is not signed by its keys: {error}") from None


# ---------------------------------------------------------------------------
# Making metadata
# ---------------------------------------------------------------------------

def make_root(version: int, root_keys: list[bytes], online: bytes, now: datetime) -> Metadata:
    keys = [public_key(raw) for raw in root_keys]
    if len({key.keyid for key in keys}) < 3:
        raise TrustError("metadata_invalid", "Three different root keys are needed.")
    fast = public_key(online)
    if fast.keyid in {key.keyid for key in keys}:
        raise TrustError("metadata_invalid", "The online key must not be a root key.")
    slow = [key.keyid for key in keys]
    return Metadata(Root(version=version, expires=expiry("root", now), keys={key.keyid: key for key in [*keys, fast]},
                         consistent_snapshot=True, roles={
                             "root": Role(slow, ROOT_THRESHOLD), "targets": Role(slow, ROOT_THRESHOLD),
                             "snapshot": Role([fast.keyid], 1), "timestamp": Role([fast.keyid], 1)}))


def make_targets(version: int, stable: list[bytes], online: bytes, files: dict[str, bytes], now: datetime) -> Metadata:
    slow, fast = [public_key(raw) for raw in stable], public_key(online)
    delegated = {}
    for stream, (product, channel) in STREAMS.items():
        keyids = [key.keyid for key in slow] if channel == "stable" else [fast.keyid]
        delegated[stream] = DelegatedRole(stream, keyids, 1, True, [f"{product}/{channel}.json", f"packages/{product}/{channel}/*/*"])
    return Metadata(Targets(version=version, expires=expiry("targets", now),
                            targets={path: TargetFile.from_data(path, data, ["sha256"]) for path, data in files.items()},
                            delegations=Delegations({key.keyid: key for key in [*slow, fast]}, delegated)))


def make_stream(manifest: dict, data: bytes, now: datetime) -> Metadata:
    """The role of one stream. Follows from the manifest alone, so nobody can slip in another file."""
    stream = f"{manifest['product']}-{manifest['channel']}"
    path = manifest_path(stream)
    targets = {path: TargetFile.from_data(path, data, ["sha256"])}
    for entry in manifest["releases"]:
        for artifact in entry["release"]["artifacts"]:
            targets[artifact["url"]] = TargetFile(artifact["size"], {"sha256": artifact["sha256"]}, artifact["url"])
    return Metadata(Targets(version=manifest["manifest_version"], expires=expiry(manifest["channel"], now), targets=targets))


def make_snapshot(version: int, roles: dict[str, Metadata], now: datetime) -> Metadata:
    return Metadata(Snapshot(version=version, expires=expiry("snapshot", now),
                             meta={f"{name}.json": MetaFile.from_data(role.signed.version, role.to_bytes(), ["sha256"])
                                   for name, role in roles.items()}))


def make_timestamp(version: int, snapshot: Metadata, now: datetime) -> Metadata:
    return Metadata(Timestamp(version=version, expires=expiry("timestamp", now),
                              snapshot_meta=MetaFile.from_data(snapshot.signed.version, snapshot.to_bytes(), ["sha256"])))


# ---------------------------------------------------------------------------
# Checking metadata
# ---------------------------------------------------------------------------

@dataclass
class Trust:
    """What the root keys have signed."""
    root: Metadata
    targets: Metadata
    files: dict[str, bytes]  # the two documents below trust/

    @property
    def release_keys(self) -> dict:
        return canonical.loads(self.files[RELEASE_KEYS])

    def check(self) -> None:
        verify(self.root, "root", self.root)
        verify(self.root, "targets", self.targets)
        if self.files.keys() != {RELEASE_KEYS, ENDPOINTS} or self.targets.signed.targets.keys() != self.files.keys():
            raise TrustError("metadata_invalid", "targets does not list exactly the two trust documents.")
        for path, data in self.files.items():
            check_file(self.targets.signed.targets[path], data)
        delegations = self.targets.signed.delegations
        if delegations is None or not delegations.roles or delegations.roles.keys() != STREAMS.keys():
            raise TrustError("metadata_invalid", "targets does not delegate exactly the known streams.")
        stable = set(self.release_keys["channels"]["stable"])
        if any(set(delegations.roles[f"{product}-stable"].keyids) != stable for product in schema.COMPONENTS):
            raise TrustError("metadata_invalid", "The stable keys of release-keys.json and targets differ.")
        online = {keyid for name in ("snapshot", "timestamp") for keyid in self.root.signed.roles[name].keyids}
        online |= {keyid for product in schema.COMPONENTS for keyid in delegations.roles[f"{product}-beta"].keyids}
        if online & self.release_keys["keys"].keys():
            raise TrustError("metadata_invalid", "The online key must not sign releases.")

    def check_stream(self, stream: str, metadata: Metadata, data: bytes) -> dict:
        """Returns the manifest after checking the role, every release and the list of files."""
        verify(self.targets, stream, metadata)
        manifest = canonical.loads(data)
        schema.check_manifest(manifest, *STREAMS[stream])
        for entry in manifest["releases"]:
            releases.verify(entry["release"], entry["signature"], self.release_keys)
        expected = make_stream(manifest, data, metadata.signed.expires)
        if metadata.signed.version != manifest["manifest_version"] or metadata.signed.targets != expected.signed.targets:
            raise TrustError("metadata_invalid", f"{stream} does not match its manifest.")
        return manifest


def check_file(target: TargetFile, data: bytes) -> None:
    try:
        target.verify_length_and_hashes(data)
    except RepositoryError:
        raise TrustError("metadata_invalid", f"{target.path} has another content than signed.") from None


def newest(directory: Path, name: str) -> Path | None:
    found = [(int(match[1]), path) for path in directory.glob(f"*.{name}.json")
             if (match := re.fullmatch(rf"([1-9][0-9]*)\.{name}\.json", path.name))]
    return max(found)[1] if found else None


def load_trust(directory: Path) -> Trust:
    """Reads and checks a trust directory written by sg_sign.py init."""
    root, targets = newest(directory, "root"), newest(directory, "targets")
    if root is None or targets is None:
        raise TrustError("metadata_invalid", f"{directory} contains no root and targets metadata.")
    trust = Trust(parse(root.read_bytes(), Root), parse(targets.read_bytes(), Targets),
                  {path: (directory / path).read_bytes() for path in (RELEASE_KEYS, ENDPOINTS)})
    trust.check()
    return trust


def make_trust_files(stable: list[bytes], beta: list[bytes], urls: list[str], serial: int) -> dict[str, bytes]:
    if set(stable) & set(beta):
        raise TrustError("metadata_invalid", "Stable and beta must not share a key.")
    if not urls or not all(re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?/([A-Za-z0-9._-]+/)*", url) for url in urls):
        raise TrustError("metadata_invalid", "An address must begin with https:// and end with a slash.")
    return {RELEASE_KEYS: canonical.dumps(releases.make_release_keys(stable, beta)),
            ENDPOINTS: canonical.dumps({"schema": 1, "serial": serial, "api_base_urls": urls})}


def raw_key(document: dict) -> bytes:
    """The key of a *.pub.json file."""
    raw = base64.b64decode(document["public"], validate=True)
    if len(raw) != 32 or releases.key_id(raw) != document["keyid"]:
        raise TrustError("metadata_invalid", "The public key is damaged.")
    return raw
