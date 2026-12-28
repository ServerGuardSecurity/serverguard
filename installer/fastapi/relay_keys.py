#!/usr/bin/env python3
"""Keys of Central for Agent Relay v2 (docs/02-architecture/agent-relay.md, 3.2).

    /etc/serverguard/relay/ca.key, ca.crt          Relay CA: signs certificates of agents and of the signer
    /etc/serverguard/relay/signer.key, signer.crt  Relay Signer: signs relay configurations and receipts
    /etc/serverguard/relay/event-<kid>.key         X25519: decrypts the events agents send through neighbours

The API runs with ProtectSystem=strict and cannot write /etc, so root makes
the keys once, at installation or update (setup_https.py calls this file):

    .venv/bin/python relay_keys.py --init               make what is missing, never replace
    .venv/bin/python relay_keys.py --rotate-event-key   a new event key; the old ones keep decrypting

Files are root:serverguard 0640 in a directory 0750: the API reads them,
nobody else. Only public parts go into the database (relay_central_keys).
"""

from __future__ import annotations

import argparse
import grp
import logging
import os
import secrets
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DIRECTORY = Path("/etc/serverguard/relay")
CONFIG_KEY = "SERVERGUARD_RELAY_KEY_DIR"
SERVICE_GROUP = "serverguard"

logger = logging.getLogger("serverguard.relay_keys")


def _write(path: Path, data: bytes, group: int | None) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if group is not None:
        os.chown(temporary, 0, group)
        os.chmod(temporary, 0o640)
    os.replace(temporary, path)


def _group() -> int | None:
    if os.geteuid() != 0:
        return None  # tests and development: the files belong to whoever runs this
    try:
        return grp.getgrnam(SERVICE_GROUP).gr_gid
    except KeyError:
        return None


def init(directory: Path = DEFAULT_DIRECTORY) -> list[str]:
    """Create the keys that are missing. Returns the names of new files."""
    import relay_crypto as rc
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    group = _group()
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    if group is not None:
        os.chown(directory, 0, group)
        os.chmod(directory, 0o750)
    made: list[str] = []
    if not (directory / "ca.key").exists():
        if (directory / "signer.crt").exists():
            raise RuntimeError(f"{directory}/ca.key is missing but signer.crt exists: restore the CA from the backup.")
        ca_key, ca = rc.new_ca("ServerGuard Relay CA")
        _write(directory / "ca.crt", rc.certificate_pem(ca), group)
        _write(directory / "ca.key", rc.private_pem(ca_key), group)
        made += ["ca.key", "ca.crt"]
    ca_key = rc.load_private((directory / "ca.key").read_bytes())
    ca = rc.load_certificate((directory / "ca.crt").read_bytes())
    if not (directory / "signer.key").exists():
        signer = rc.new_identity()
        _write(directory / "signer.crt", rc.certificate_pem(rc.issue_signer(ca_key, ca, signer.public_key())), group)
        _write(directory / "signer.key", rc.private_pem(signer), group)
        made += ["signer.key", "signer.crt"]
    if not list(directory.glob("event-*.key")):
        name = f"event-ek-{secrets.token_hex(4)}.key"
        _write(directory / name, rc.private_pem(X25519PrivateKey.generate()), group)
        made.append(name)
    return made


def rotate_event_key(directory: Path = DEFAULT_DIRECTORY) -> str:
    import relay_crypto as rc
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    kid = f"ek-{secrets.token_hex(4)}"
    _write(directory / f"event-{kid}.key", rc.private_pem(X25519PrivateKey.generate()), _group())
    return kid


@dataclass
class CentralKeys:
    """Everything the API needs, read from the directory."""

    ca_key: object
    ca: object
    signer_key: object
    signer: object
    # kid -> (private key, file modification time): the newest one encrypts.
    event_keys: dict[str, tuple[object, float]] = field(default_factory=dict)

    @property
    def current_kid(self) -> str:
        return max(self.event_keys, key=lambda kid: (self.event_keys[kid][1], kid))

    def decrypting(self) -> dict[str, object]:
        return {kid: key for kid, (key, _) in self.event_keys.items()}


class KeyStore:
    """Loads the keys once and again when files change; None while they are missing."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.lock = threading.Lock()
        self.stamp: tuple | None = None
        self.keys: CentralKeys | None = None

    def _stamp(self) -> tuple:
        try:
            return tuple(sorted((p.name, p.stat().st_mtime_ns) for p in self.directory.iterdir()))
        except OSError:
            return ()

    def get(self) -> CentralKeys | None:
        with self.lock:
            stamp = self._stamp()
            if stamp != self.stamp:
                self.stamp, self.keys = stamp, self._load()
            return self.keys

    def _load(self) -> CentralKeys | None:
        import relay_crypto as rc

        try:
            keys = CentralKeys(
                ca_key=rc.load_private((self.directory / "ca.key").read_bytes()),
                ca=rc.load_certificate((self.directory / "ca.crt").read_bytes()),
                signer_key=rc.load_private((self.directory / "signer.key").read_bytes()),
                signer=rc.load_certificate((self.directory / "signer.crt").read_bytes()),
            )
            for path in self.directory.glob("event-*.key"):
                kid = path.name[len("event-") : -len(".key")]
                keys.event_keys[kid] = (rc.load_private(path.read_bytes()), path.stat().st_mtime)
        except (OSError, ValueError) as error:
            logger.warning("Relay keys in %s are not usable: %s", self.directory, error)
            return None
        if not keys.event_keys:
            logger.warning("Relay keys in %s have no event key", self.directory)
            return None
        return keys


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIRECTORY)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--init", action="store_true")
    action.add_argument("--rotate-event-key", action="store_true")
    options = parser.parse_args(arguments)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if options.init:
        made = init(options.dir)
        print("Relay keys: " + (", ".join(made) + " created" if made else "all present"))  # noqa: T201 - command line
    else:
        print(f"New event key {rotate_event_key(options.dir)}; the API uses it from now on.")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
