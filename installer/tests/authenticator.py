"""A security key made of software, for tests only.

Its certificate comes from a manufacturer that exists only in the test database.
A real Central does not know this manufacturer and refuses such a key.
"""

import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import AttestationObject, AttestedCredentialData, AuthenticatorData, CollectedClientData

PRESENT, VERIFIED, COPYABLE, ATTESTED = 0x01, 0x04, 0x08, 0x40


def certificate(subject, public_key, issuer, signer, ca, aaguid=None, host=None):
    name = [
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "SE"),
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, subject),
    ]
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(name))
        .issuer_name(issuer or x509.Name(name))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if aaguid:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"), b"\x04\x10" + aaguid),
            critical=False,
        )
    if host:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
    return builder.sign(signer, hashes.SHA256())


class Manufacturer:
    def __init__(self, name="Test manufacturer"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.root = certificate(name, self.key.public_key(), None, self.key, True)

    def certify(self, name, public_key, **extra):
        return certificate(name, public_key, self.root.subject, self.key, False, **extra)


def der(item):
    return item.public_bytes(serialization.Encoding.DER)


class SoftKey:
    def __init__(self, manufacturer, model: uuid.UUID, flags=PRESENT | VERIFIED):
        self.model, self.flags, self.counter = model, flags, 1
        self.batch_key = ec.generate_private_key(ec.SECP256R1())
        self.batch = manufacturer.certify("Test key", self.batch_key.public_key(), aaguid=model.bytes)
        self.renew()

    def renew(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)

    @property
    def public_key(self):
        return cbor.encode(ES256.from_cryptography_key(self.private.public_key()))

    def data(self, rp_id, flags=0, credential=b""):
        self.counter += 1
        return AuthenticatorData.create(
            hashlib.sha256(rp_id.encode()).digest(), self.flags | flags, self.counter, credential
        )

    def create(self, answer, origin=None, self_signed=False, fmt="packed"):
        """Answer of the device and the client to .../register/begin."""
        options = answer["options"]
        self.renew()
        credential = AttestedCredentialData.create(
            self.model.bytes, self.credential_id, ES256.from_cryptography_key(self.private.public_key())
        )
        data = self.data(options["rp"]["id"], ATTESTED, credential)
        client = CollectedClientData.create("webauthn.create", options["challenge"], origin or answer["origin"])
        signer = self.private if self_signed else self.batch_key
        statement = {"alg": -7, "sig": signer.sign(data + client.hash, ec.ECDSA(hashes.SHA256()))}
        if not self_signed:
            statement["x5c"] = [der(self.batch)]
        if fmt == "none":
            statement = {}
        return {
            "challenge_id": answer["challenge_id"],
            "client_data": websafe_encode(client),
            "attestation_object": websafe_encode(AttestationObject.create(fmt, data, statement)),
        }

    def get(self, answer, origin=None, signer=None, rp_id=None):
        """Answer of the device and the client to .../challenge or .../confirm/begin."""
        options = answer["options"]
        data = self.data(rp_id or options["rpId"])
        client = CollectedClientData.create("webauthn.get", options["challenge"], origin or answer["origin"])
        signature = (signer or self.private).sign(data + client.hash, ec.ECDSA(hashes.SHA256()))
        return {
            "challenge_id": answer["challenge_id"],
            "credential_id": websafe_encode(self.credential_id),
            "authenticator_data": websafe_encode(data),
            "client_data": websafe_encode(client),
            "signature": websafe_encode(signature),
        }


__all__ = ["COPYABLE", "Manufacturer", "PRESENT", "SoftKey", "VERIFIED", "der", "websafe_decode", "websafe_encode"]
