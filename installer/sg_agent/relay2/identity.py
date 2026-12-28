"""The relay identity of this server: an Ed25519 key made here, never sent anywhere.

    /etc/serverguard-agent/relay/identity.key   0600, the private key
    /etc/serverguard-agent/relay/identity.crt   certificate of the Relay CA of Central
    /etc/serverguard-agent/relay/ca.crt         the Relay CA, learnt through Desktop (D4)
    /etc/serverguard-agent/relay/signer.crt     Relay Signer of Central: configurations and receipts
    /etc/serverguard-agent/relay/identity.json  agent and server id, when registered
    /etc/serverguard-agent/relay/next.key       during a renewal: the new key, until its certificate came

Registration (docs 3.3): ``relay-init`` makes the key and prints the request,
Desktop takes it to Central with the one-time token and brings back the answer,
``relay-install`` checks that answer against the key and keeps it.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sg_agent.core import relay_crypto as rc
from sg_agent.core import storage


def directory() -> Path:
    return storage.CONFIG_DIRECTORY / "relay"


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


@dataclass
class Identity:
    agent: str
    server: str
    key: Any
    certificate: Any
    ca: Any
    signer: Any
    root: Path
    registered_at: float
    previous_registration: float | None

    @property
    def certificate_der(self) -> bytes:
        return rc.certificate_der(self.certificate)

    @property
    def serial(self) -> str:
        return rc.serial(self.certificate)

    @property
    def files(self) -> tuple[Path, Path, Path]:
        """(certificate, key, CA) as PEM files, for ssl."""
        return self.root / "identity.crt", self.root / "identity.key", self.root / "ca.crt"

    def expires_at(self) -> float:
        return rc.validity(self.certificate)[1]

    def renewal_due(self, now: float) -> bool:
        """At two thirds of the lifetime, as docs 5 says."""
        start, end = rc.validity(self.certificate)
        return now >= start + (end - start) * 2 / 3


def make_request(root: Path | None = None, new_key: bool = False) -> bytes:
    """The key (made if missing) and a certificate request for it."""
    root = root or directory()
    path = root / "identity.key"
    if new_key or not path.exists():
        _write(path, rc.private_pem(rc.new_identity()))
    return rc.make_csr(rc.load_private(path.read_bytes()))


def install(answer: dict, root: Path | None = None) -> Identity:
    """Keep the answer of /api/v1/agents/relay/register after checking it fits the key."""
    root = root or directory()
    key = rc.load_private((root / "identity.key").read_bytes())
    certificate = rc.load_certificate(rc.unb64(answer["certificate"]))
    ca = rc.load_certificate(rc.unb64(answer["ca"]))
    signer = rc.load_certificate(rc.unb64(answer["signer"]))
    public = rc.check_issued(certificate, ca)
    if rc.raw_public(public) != rc.raw_public(key.public_key()):
        raise rc.RelayCryptoError("the certificate is not for the key of this server")
    rc.check_issued(signer, ca)
    agent, server = rc.identity_of(certificate)
    if (agent, server) != (answer.get("agent"), answer.get("server")):
        raise rc.RelayCryptoError("the answer names another agent")
    previous = None
    known = root / "identity.json"
    if known.exists():
        try:
            previous = float(json.loads(known.read_text())["registered_at"])
        except (OSError, ValueError, KeyError, TypeError):
            previous = None
    _write(root / "identity.crt", rc.certificate_pem(certificate))
    _write(root / "ca.crt", rc.certificate_pem(ca))
    _write(root / "signer.crt", rc.certificate_pem(signer))
    record = {"agent": agent, "server": server, "registered_at": time.time(), "previous_registration": previous}
    _write(known, json.dumps(record).encode())
    return load(root)


def load(root: Path | None = None) -> Identity | None:
    root = root or directory()
    try:
        record = json.loads((root / "identity.json").read_text())
        identity = Identity(
            agent=record["agent"],
            server=record["server"],
            key=rc.load_private((root / "identity.key").read_bytes()),
            certificate=rc.load_certificate((root / "identity.crt").read_bytes()),
            ca=rc.load_certificate((root / "ca.crt").read_bytes()),
            signer=rc.load_certificate((root / "signer.crt").read_bytes()),
            root=root,
            registered_at=float(record["registered_at"]),
            previous_registration=record.get("previous_registration"),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return identity


def begin_renewal(identity: Identity) -> bytes:
    """A new key, kept apart until Central sent its certificate."""
    path = identity.root / "next.key"
    if not path.exists():
        _write(path, rc.private_pem(rc.new_identity()))
    return rc.make_csr(rc.load_private(path.read_bytes()))


def finish_renewal(identity: Identity, certificate_der: bytes) -> Identity:
    """Take the renewed certificate if it is for the new key; the old one stops being used."""
    path = identity.root / "next.key"
    key = rc.load_private(path.read_bytes())
    certificate = rc.load_certificate(certificate_der)
    public = rc.check_issued(certificate, identity.ca)
    if rc.raw_public(public) != rc.raw_public(key.public_key()):
        raise rc.RelayCryptoError("the renewed certificate is not for the new key")
    if rc.identity_of(certificate) != (identity.agent, identity.server):
        raise rc.RelayCryptoError("the renewed certificate names another agent")
    _write(identity.root / "identity.crt", rc.certificate_pem(certificate))
    os.replace(path, identity.root / "identity.key")
    return load(identity.root)
