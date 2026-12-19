"""Signatures of releases and the decision whether a release may be installed."""

import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import TrustError, canonical, schema, versions

# Keeps a signature of TUF metadata from passing as one of a release.
DOMAIN = b"ServerGuard-Release-v1\n"


def key_id(public: bytes) -> str:
    """The same identifier as in TUF."""
    return hashlib.sha256(canonical.dumps(
        {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": public.hex()}})).hexdigest()


def signed_bytes(release: dict) -> bytes:
    return DOMAIN + canonical.dumps(release)


def sign(release: dict, key: Ed25519PrivateKey) -> dict:
    schema.check_release(release)
    return {"keyid": key_id(key.public_key().public_bytes_raw()), "alg": "ed25519",
            "sig": base64.b64encode(key.sign(signed_bytes(release))).decode()}


def make_release_keys(stable: list[bytes], beta: list[bytes]) -> dict:
    return {"schema": schema.SCHEMA,
            "keys": {key_id(public): {"alg": "ed25519", "public": base64.b64encode(public).decode()}
                     for public in stable + beta},
            "channels": {"stable": [key_id(public) for public in stable], "beta": [key_id(public) for public in beta]}}


def verify(release, signature, release_keys: dict) -> None:
    """release_keys is trust/release-keys.json, already verified by its own signature."""
    schema.check_release(release)
    schema.check_signature(signature)
    try:
        allowed = signature["keyid"] in release_keys["channels"][release["channel"]]
        public = base64.b64decode(release_keys["keys"][signature["keyid"]]["public"], validate=True) if allowed else b""
        if not allowed or key_id(public) != signature["keyid"]:
            raise InvalidSignature
        Ed25519PublicKey.from_public_bytes(public).verify(
            base64.b64decode(signature["sig"], validate=True), signed_bytes(release))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise TrustError("release_signature_invalid",
                         f"{release['release_id']} is not signed by a key of channel {release['channel']}.") from None


def check_upgrade(version: str, installed: str | None, floor: str | None = None) -> None:
    """floor is the highest version this machine has ever confirmed."""
    for known in (installed, floor):
        if known is not None and versions.parse(version) <= versions.parse(known):
            raise TrustError("downgrade", f"Version {version} is not newer than {known}.")


def check_requirements(release: dict, present: dict[str, str]) -> None:
    for name, minimum in release["requires"].items():
        parse = versions.parse_system if name in schema.SYSTEM_REQUIREMENTS else versions.parse
        if name not in present or parse(present[name]) < parse(minimum):
            raise TrustError("incompatible", f"{name} {minimum} or newer is needed, present: {present.get(name, 'unknown')}.")


def check_dependencies(release: dict, components: dict[str, str]) -> None:
    for item in release["dependencies"]:
        version = components.get(item["component"])
        if version is None:
            raise TrustError("dependency_missing", f"{item['component']} is missing.")
        if not versions.in_range(version, item["range"]):
            raise TrustError("incompatible", f"{item['component']} {version} is not in {item['range']}.")


def find(manifest: dict, release_id: str, release_keys: dict) -> dict:
    """A verified, not revoked release of a checked manifest."""
    if any(item["release_id"] == release_id for item in manifest["revoked"]):
        raise TrustError("release_revoked", f"{release_id} was revoked.")
    for entry in manifest["releases"]:
        if entry["release"]["release_id"] == release_id:
            verify(entry["release"], entry["signature"], release_keys)
            return entry["release"]
    raise TrustError("manifest_invalid", f"{release_id} is not in the manifest.")
