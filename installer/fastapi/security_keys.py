#!/usr/bin/env python3
"""FIDO2 security keys: what the database cannot check itself.

The database makes the challenges, uses each of them once and decides who may do
what (sg_key_*, sg_approval_* in migration_1.7.0_protected_operations.sql).
This module checks signatures and the attestation of the manufacturer. All
cryptography is done by the library ``fido2`` of Yubico.

Accepted are only devices
* of a model that root allowed on Central (security_admin.py), proven by the
  certificate of the manufacturer: a program cannot pretend to be a key,
* that ask for their PIN and have been touched,
* whose private key cannot be copied (no synchronized passkeys).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from cryptography import x509
from fido2 import cbor
from fido2.attestation import AttestationVerifier, PackedAttestation
from fido2.cose import CoseKey
from fido2.server import Fido2Server, reject_cross_origin
from fido2.utils import websafe_encode
from fido2.webauthn import (
    Aaguid,
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorData,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
)

ALGORITHMS = (-7, -8)  # ES256, Ed25519
TIMEOUT_MS = 120_000


class Rejected(Exception):
    """The answer of the key is not accepted. The message is for the log only."""


class ModelVerifier(AttestationVerifier):
    """Accepts devices whose certificate comes from the manufacturer of an allowed model."""

    def __init__(self, models: dict[UUID, list[bytes]]) -> None:
        super().__init__([PackedAttestation()])
        self.models = models

    def ca_lookup(self, attestation_result, auth_data) -> bytes | None:
        if not attestation_result.trust_path:  # signed by the key itself: proves nothing
            return None
        issuer = x509.load_der_x509_certificate(attestation_result.trust_path[-1]).issuer
        for root in self.models.get(UUID(bytes=bytes(auth_data.credential_data.aaguid)), []):
            if x509.load_der_x509_certificate(root).subject == issuer:
                return root
        return None


def _server(rp_id: str, models: dict[UUID, list[bytes]] | None = None) -> Fido2Server:
    # The client is a program and not a web page; it uses this fixed origin.
    return Fido2Server(
        PublicKeyCredentialRpEntity(name="ServerGuard Central", id=rp_id),
        attestation="direct",
        verify_origin=lambda origin: origin == "https://" + rp_id,
        verify_attestation=ModelVerifier(models or {}),
        timeout=TIMEOUT_MS,
        allowed_algorithms=ALGORITHMS,
        verify_top_origin=reject_cross_origin,
    )


def _state(challenge: bytes) -> dict[str, Any]:
    return {
        "challenge": websafe_encode(challenge),
        "user_verification": "required",
        "allowed_algorithms": list(ALGORITHMS),
    }


def _descriptors(question: dict[str, Any]) -> list[PublicKeyCredentialDescriptor]:
    return [
        PublicKeyCredentialDescriptor(type=PublicKeyCredentialType.PUBLIC_KEY, id=bytes.fromhex(item))
        for item in question["credentials"]
    ]


def _answer(question: dict[str, Any], options) -> dict[str, Any]:
    """For the client: standard WebAuthn options, binary values as base64url."""
    return {
        "challenge_id": question["challenge_id"],
        "expires_at": float(question["expires_at"]),
        "origin": "https://" + question["rp_id"],
        "options": json.loads(json.dumps(dict(options.public_key), default=dict)),
    }


def registration_options(question: dict[str, Any]) -> dict[str, Any]:
    user = PublicKeyCredentialUserEntity(
        id=UUID(question["user_id"]).bytes, name=question["username"], display_name=question["username"]
    )
    options, _ = _server(question["rp_id"]).register_begin(
        user,
        credentials=_descriptors(question),
        resident_key_requirement="discouraged",
        user_verification="required",
        authenticator_attachment="cross-platform",
        challenge=bytes.fromhex(question["challenge"]),
    )
    return _answer(question, options)


def assertion_options(question: dict[str, Any]) -> dict[str, Any]:
    options, _ = _server(question["rp_id"]).authenticate_begin(
        _descriptors(question), user_verification="required", challenge=bytes.fromhex(question["challenge"])
    )
    return _answer(question, options)


def check_registration(
    rp_id: str, challenge: bytes, models: dict[UUID, list[bytes]], client_data: bytes, attestation: bytes
) -> AuthenticatorData:
    """Returns the data of the new key or raises Rejected."""
    try:
        credential = AttestationObject(attestation).auth_data.credential_data
        data = _server(rp_id, models).register_complete(
            _state(challenge),
            {
                "rawId": websafe_encode(credential.credential_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": websafe_encode(client_data),
                    "attestationObject": websafe_encode(attestation),
                },
            },
        )
    except Exception as error:  # untrusted input: the library raises many types
        raise Rejected(f"{type(error).__name__}: {error}") from error
    if data.is_backup_eligible():
        raise Rejected("The private key can be copied (synchronized passkey).")
    return data


def check_assertion(
    rp_id: str,
    challenge: bytes,
    credential_id: bytes,
    public_key: bytes,
    authenticator_data: bytes,
    client_data: bytes,
    signature: bytes,
) -> None:
    """Raises Rejected unless this key has signed this challenge."""
    try:
        credential = AttestedCredentialData.create(Aaguid.NONE, credential_id, CoseKey.parse(cbor.decode(public_key)))
        _server(rp_id).authenticate_complete(
            _state(challenge),
            [credential],
            {
                "rawId": websafe_encode(credential_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": websafe_encode(client_data),
                    "authenticatorData": websafe_encode(authenticator_data),
                    "signature": websafe_encode(signature),
                },
            },
        )
        copyable = AuthenticatorData(authenticator_data).is_backup_eligible()
    except Exception as error:  # untrusted input: the library raises many types
        raise Rejected(f"{type(error).__name__}: {error}") from error
    if copyable:
        raise Rejected("The private key can be copied (synchronized passkey).")


def load_models(cur, only_allowed: bool = True) -> dict[UUID, list[bytes]]:
    cur.execute("SELECT aaguid, roots FROM security_key_models WHERE disabled_at IS NULL OR NOT %s", (only_allowed,))
    return {aaguid: [bytes(root) for root in roots] for aaguid, roots in cur.fetchall()}


# ==========================================================================
# Checking stored evidence again
# ==========================================================================


def _check_stored(cur, assertion_id: int, key_id: int, purpose: str, object_id: UUID, expected: dict[str, str]) -> None:
    cur.execute(
        """SELECT a.context, a.authenticator_data, a.client_data, a.signature, a.key_id, a.purpose,
                          k.credential_id, k.public_key
                   FROM security_assertions a JOIN security_keys k ON k.id=a.key_id WHERE a.id=%s""",
        (assertion_id,),
    )
    row = cur.fetchone()
    if row is None:
        raise Rejected("There is no signature.")
    context, data, client_data, signature, signed_with, signed_for, credential_id, public_key = row
    content = json.loads(context)
    if (
        signed_with != key_id
        or signed_for != purpose
        or content["purpose"] != purpose
        or content["object"] != str(object_id)
        or any(content["subject"].get(k) != v for k, v in expected.items())
    ):
        raise Rejected("The signature belongs to something else.")
    check_assertion(
        content["rp_id"],
        hashlib.sha256(context.encode()).digest(),
        credential_id,
        public_key,
        data,
        client_data,
        signature,
    )


def check_approvals(cur, operation: UUID) -> int:
    """Check the signatures of all approvals of an operation again. Returns how
    many approvals were given with the password: they leave nothing to check.
    Whether that is allowed is decided by the database (sg_check_approver)."""
    cur.execute(
        """SELECT a.assertion_id, a.key_id, a.part, a.operation_hash FROM operation_approvals a
                   JOIN protected_operations o ON o.id=a.operation_id WHERE o.public_id=%s""",
        (operation,),
    )
    approvals = cur.fetchall()
    if not approvals:
        raise Rejected("There is no approval.")
    passwords = 0
    for assertion_id, key_id, part, operation_hash in approvals:
        if key_id is None:
            passwords += 1
            continue
        _check_stored(cur, assertion_id, key_id, "approve", operation, {"part": part, "operation_hash": operation_hash})
    return passwords


def check_key(cur, key_id: int) -> None:
    """Check again how a key was registered and confirmed. Models disabled later
    count here: the question is whether the record is genuine."""
    cur.execute(
        """SELECT public_id, credential_id, public_key, aaguid, registration_context, registration_client_data,
                          attestation, confirmation_id, confirmed_at IS NOT NULL, vouched, fingerprint,
                          (SELECT key_id FROM security_assertions WHERE id=confirmation_id)
                   FROM security_keys WHERE id=%s""",
        (key_id,),
    )
    (
        public_id,
        credential_id,
        public_key,
        aaguid,
        context,
        client_data,
        attestation,
        confirmation,
        confirmed,
        vouched,
        fingerprint,
        confirmed_with,
    ) = cur.fetchone()
    if context is None or client_data is None or attestation is None:
        raise Rejected("There is no evidence of the registration.")
    data = check_registration(
        json.loads(context)["rp_id"],
        hashlib.sha256(context.encode()).digest(),
        load_models(cur, only_allowed=False),
        client_data,
        attestation,
    )
    found = data.credential_data
    if (
        found.credential_id != credential_id
        or cbor.encode(found.public_key) != public_key
        or bytes(found.aaguid) != aaguid.bytes
    ):
        raise Rejected("The key is not the registered one.")
    if confirmation is not None:
        _check_stored(cur, confirmation, confirmed_with, "confirm_key", public_id, {"fingerprint": fingerprint})
    elif confirmed and not vouched:
        raise Rejected("Nobody has confirmed this key.")
