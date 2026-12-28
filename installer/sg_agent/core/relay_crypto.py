"""Cryptography of Agent Relay v2 (docs/02-architecture/agent-relay.md, 3.2-3.5).

The same file is installer/fastapi/relay_crypto.py (Central) and
installer/sg_agent/core/relay_crypto.py (agent): Central does not get the
agent's code. tests/test_relay_crypto.py keeps the two copies equal.

* Every agent has an Ed25519 identity key, made on its own server, and a
  certificate of the Relay CA of Central for it.
* An event travels in an envelope: its content is encrypted for Central
  (X25519 + HKDF-SHA256 + AES-256-GCM, a new ephemeral key per event) and the
  header and ciphertext are signed with the identity key of the source.
  A neighbour can check who sent it, but cannot read or change it.
* Every neighbour on the way adds an entry signed with its own key.
* Central signs relay configurations and receipts with its Relay Signer key.

Needs the package "cryptography" (3.4 or newer). An agent with the relay
switched off never imports this file.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import os
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VERSION = 2
EVENT_DOMAIN = b"SG-RELAY-EVENT-v2\x00"
HOP_DOMAIN = b"SG-RELAY-HOP-v2\x00"
KDF_INFO = b"serverguard-relay-v2/event"
# Signed documents of Central: their kind is part of what is signed.
DOCUMENT_DOMAIN = b"SG-RELAY-DOC-v2\x00"
AGENT_URI = "urn:serverguard:agent:"
SERVER_URI = "urn:serverguard:server:"
MAX_HOPS_LIMIT = 8
_UTC = _dt.timezone.utc  # noqa: UP017 - agents run on Python 3.10, which has no datetime.UTC


class RelayCryptoError(ValueError):
    """Something does not verify. The message says what, never a secret."""


# ----------------------------------------------------------------- encoding


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: Any, size: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise RelayCryptoError("not base64 text")
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as error:
        raise RelayCryptoError("not base64 text") from error
    if size is not None and len(data) != size:
        raise RelayCryptoError("wrong length")
    return data


def _utc(moment: _dt.datetime) -> _dt.datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=_UTC)


def _not_before(certificate: x509.Certificate) -> _dt.datetime:
    return _utc(getattr(certificate, "not_valid_before_utc", None) or certificate.not_valid_before)


def _not_after(certificate: x509.Certificate) -> _dt.datetime:
    return _utc(getattr(certificate, "not_valid_after_utc", None) or certificate.not_valid_after)


# --------------------------------------------------------------------- keys


def new_identity() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_pem(key: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def load_private(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


def raw_public(key: Ed25519PublicKey | X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_public(raw: bytes) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as error:
        raise RelayCryptoError("not an Ed25519 key") from error


def x25519_public(raw: bytes) -> X25519PublicKey:
    try:
        return X25519PublicKey.from_public_bytes(raw)
    except ValueError as error:
        raise RelayCryptoError("not an X25519 key") from error


# ------------------------------------------------------------- certificates


def make_csr(identity: Ed25519PrivateKey) -> bytes:
    """A request for a certificate. Central decides the names, not the agent."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "serverguard-agent")])
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(identity, None)
        .public_bytes(serialization.Encoding.PEM)
    )


def load_csr(pem: bytes) -> Ed25519PublicKey:
    """The public key of a request whose signature proves it has the private key."""
    try:
        request = x509.load_pem_x509_csr(pem)
    except ValueError as error:
        raise RelayCryptoError("not a certificate request") from error
    key = request.public_key()
    if not isinstance(key, Ed25519PublicKey) or not request.is_signature_valid:
        raise RelayCryptoError("the request is not signed by an Ed25519 key")
    return key


def _builder(subject: str, issuer: x509.Name | None, public_key, days: int, now: _dt.datetime):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer or name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=days))
    )


def new_ca(name: str, days: int = 3650, now: _dt.datetime | None = None):
    now = now or _dt.datetime.now(_UTC)
    key = Ed25519PrivateKey.generate()
    certificate = (
        _builder(name, None, key.public_key(), days, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(key, None)
    )
    return key, certificate


def issue_signer(ca_key: Ed25519PrivateKey, ca: x509.Certificate, signer: Ed25519PublicKey, days: int = 3650):
    now = _dt.datetime.now(_UTC)
    return (
        _builder("ServerGuard Relay Signer", ca.subject, signer, days, now)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .sign(ca_key, None)
    )


def issue_agent(
    ca_key: Ed25519PrivateKey,
    ca: x509.Certificate,
    identity: Ed25519PublicKey,
    agent: str,
    server: str,
    days: int = 30,
    now: _dt.datetime | None = None,
) -> x509.Certificate:
    now = now or _dt.datetime.now(_UTC)
    return (
        _builder(agent, ca.subject, identity, days, now)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(AGENT_URI + agent), x509.UniformResourceIdentifier(SERVER_URI + server)]
            ),
            critical=False,
        )
        .sign(ca_key, None)
    )


def certificate_der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


def certificate_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def load_certificate(data: bytes) -> x509.Certificate:
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            return x509.load_pem_x509_certificate(data)
        return x509.load_der_x509_certificate(data)
    except ValueError as error:
        raise RelayCryptoError("not a certificate") from error


def fingerprint(certificate: x509.Certificate) -> str:
    return certificate.fingerprint(hashes.SHA256()).hex()


def serial(certificate: x509.Certificate) -> str:
    return format(certificate.serial_number, "x")


def identity_of(certificate: x509.Certificate) -> tuple[str, str]:
    """(agent, server) from the names Central wrote into the certificate."""
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as error:
        raise RelayCryptoError("the certificate names no agent") from error
    uris = names.get_values_for_type(x509.UniformResourceIdentifier)
    agents = [uri[len(AGENT_URI) :] for uri in uris if uri.startswith(AGENT_URI)]
    servers = [uri[len(SERVER_URI) :] for uri in uris if uri.startswith(SERVER_URI)]
    if len(agents) != 1 or len(servers) != 1:
        raise RelayCryptoError("the certificate names no single agent")
    return agents[0], servers[0]


def check_issued(certificate: x509.Certificate, ca: x509.Certificate, at: float | None = None) -> Ed25519PublicKey:
    """The Ed25519 key of a certificate issued by this CA and valid at that moment."""
    if certificate.issuer != ca.subject:
        raise RelayCryptoError("the certificate is from another authority")
    authority = ca.public_key()
    if not isinstance(authority, Ed25519PublicKey):
        raise RelayCryptoError("the authority key is not Ed25519")
    try:
        authority.verify(certificate.signature, certificate.tbs_certificate_bytes)
    except InvalidSignature as error:
        raise RelayCryptoError("the certificate is not signed by the authority") from error
    moment = _dt.datetime.fromtimestamp(at, _UTC) if at is not None else _dt.datetime.now(_UTC)
    if not _not_before(certificate) <= moment <= _not_after(certificate):
        raise RelayCryptoError("the certificate is not valid at that time")
    key = certificate.public_key()
    if not isinstance(key, Ed25519PublicKey):
        raise RelayCryptoError("the certificate key is not Ed25519")
    return key


def validity(certificate: x509.Certificate) -> tuple[float, float]:
    return _not_before(certificate).timestamp(), _not_after(certificate).timestamp()


# ---------------------------------------------------------------- envelopes


def _event_key(shared: bytes, event_id: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KDF_INFO + event_id.encode("ascii")).derive(
        shared
    )


def _signed_part(header: dict, enc: dict) -> bytes:
    return EVENT_DOMAIN + canonical(header) + unb64(enc["epk"]) + unb64(enc["nonce"]) + unb64(enc["ct"])


def seal(
    event: dict,
    *,
    agent: str,
    server: str,
    seq: int,
    identity: Ed25519PrivateKey,
    certificate_der: bytes,
    kid: str,
    event_key: X25519PublicKey,
    max_hops: int = 4,
    now: float,
    resealed: bool = False,
) -> dict:
    """The envelope of one event. ``event`` is exactly what the queue holds."""
    event_id = str(event["event_id"])
    header = {
        "v": VERSION,
        "event_id": event_id,
        "origin": {"agent": agent, "server": server},
        "seq": int(seq),
        "sealed_at": int(now),
        "kid": kid,
        "max_hops": max(1, min(int(max_hops), MAX_HOPS_LIMIT)),
    }
    if resealed:  # queued before the server was registered again after a compromise
        header["resealed"] = True
    ephemeral = X25519PrivateKey.generate()
    key = _event_key(ephemeral.exchange(event_key), event_id)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, canonical(event), canonical(header))
    enc = {"epk": b64(raw_public(ephemeral.public_key())), "nonce": b64(nonce), "ct": b64(ciphertext)}
    signature = identity.sign(_signed_part(header, enc))
    return {"header": header, "cert": b64(certificate_der), "enc": enc, "sig": b64(signature), "hops": []}


def check_shape(envelope: Any) -> dict:
    """The envelope, if it has the expected fields; raises otherwise."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("header"), dict):
        raise RelayCryptoError("not an envelope")
    header = envelope["header"]
    origin = header.get("origin")
    if (
        header.get("v") != VERSION
        or not isinstance(header.get("event_id"), str)
        or not isinstance(origin, dict)
        or not isinstance(origin.get("agent"), str)
        or not isinstance(origin.get("server"), str)
        or type(header.get("seq")) is not int
        or type(header.get("sealed_at")) is not int
        or not isinstance(header.get("kid"), str)
        or type(header.get("max_hops")) is not int
        or not 1 <= header["max_hops"] <= MAX_HOPS_LIMIT
    ):
        raise RelayCryptoError("the header is damaged")
    enc = envelope.get("enc")
    if not isinstance(enc, dict) or not all(isinstance(enc.get(k), str) for k in ("epk", "nonce", "ct")):
        raise RelayCryptoError("the content is damaged")
    if not isinstance(envelope.get("sig"), str) or not isinstance(envelope.get("cert"), str):
        raise RelayCryptoError("the signature is missing")
    hops = envelope.get("hops")
    if not isinstance(hops, list) or len(hops) > header["max_hops"]:
        raise RelayCryptoError("the way is damaged or too long")
    for hop in hops:
        if (
            not isinstance(hop, dict)
            or not isinstance(hop.get("agent"), str)
            or type(hop.get("received_at")) is not int
            or not isinstance(hop.get("sig"), str)
        ):
            raise RelayCryptoError("a hop entry is damaged")
    return envelope


def verify_source(envelope: dict, source: Ed25519PublicKey) -> None:
    """Raises unless the source signed exactly this header and ciphertext."""
    try:
        source.verify(unb64(envelope["sig"], 64), _signed_part(envelope["header"], envelope["enc"]))
    except InvalidSignature as error:
        raise RelayCryptoError("the signature of the source does not match") from error


def open_content(envelope: dict, event_keys: dict[str, X25519PrivateKey]) -> dict:
    """Decrypt the event (Central only). Raises if anything was changed."""
    header, enc = envelope["header"], envelope["enc"]
    private = event_keys.get(header["kid"])
    if private is None:
        raise RelayCryptoError("unknown event key")
    shared = private.exchange(x25519_public(unb64(enc["epk"], 32)))
    try:
        plain = AESGCM(_event_key(shared, header["event_id"])).decrypt(
            unb64(enc["nonce"], 12), unb64(enc["ct"]), canonical(header)
        )
    except InvalidTag as error:
        raise RelayCryptoError("the content was changed") from error
    event = json.loads(plain)
    if not isinstance(event, dict) or str(event.get("event_id")) != header["event_id"]:
        raise RelayCryptoError("the content belongs to another event")
    return event


def _hop_part(agent: str, received_at: int, previous: str) -> bytes:
    return HOP_DOMAIN + canonical({"agent": agent, "received_at": received_at, "prev": previous})


def add_hop(envelope: dict, identity: Ed25519PrivateKey, agent: str, now: float) -> dict:
    """The envelope as this neighbour passes it on."""
    previous = envelope["hops"][-1]["sig"] if envelope["hops"] else envelope["sig"]
    received_at = int(now)
    entry = {
        "agent": agent,
        "received_at": received_at,
        "sig": b64(identity.sign(_hop_part(agent, received_at, previous))),
    }
    return {**envelope, "hops": [*envelope["hops"], entry]}


def verify_hop(envelope: dict, number: int, key: Ed25519PublicKey) -> None:
    hop = envelope["hops"][number]
    previous = envelope["hops"][number - 1]["sig"] if number else envelope["sig"]
    try:
        key.verify(unb64(hop["sig"], 64), _hop_part(hop["agent"], hop["received_at"], previous))
    except InvalidSignature as error:
        raise RelayCryptoError(f"the entry of hop {number + 1} does not match") from error


# ------------------------------------------------ documents signed by Central


def sign_document(signer: Ed25519PrivateKey, kind: str, document: dict) -> dict:
    body = {**document, "kind": kind}
    return {**body, "sig": b64(signer.sign(DOCUMENT_DOMAIN + canonical(body)))}


def verify_document(signed: Any, kind: str, signer: Ed25519PublicKey) -> dict:
    if not isinstance(signed, dict) or signed.get("kind") != kind:
        raise RelayCryptoError(f"not a {kind}")
    body = {key: value for key, value in signed.items() if key != "sig"}
    try:
        signer.verify(unb64(signed.get("sig"), 64), DOCUMENT_DOMAIN + canonical(body))
    except InvalidSignature as error:
        raise RelayCryptoError(f"the {kind} is not signed by Central") from error
    return body
