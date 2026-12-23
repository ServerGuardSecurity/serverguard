#!/usr/bin/env python3
"""API of security keys (security_keys.py) and of everything they approve.

  GET  /api/v1/security-keys                        own; Super Administrators: all
  POST /api/v1/security-keys/register/begin         options for the device
  POST /api/v1/security-keys/register/finish        the new key, not confirmed yet
  POST /api/v1/security-keys/{id}/confirm/begin     somebody with a working key
  POST /api/v1/security-keys/{id}/confirm/finish
  POST /api/v1/security-keys/{id}/revoke            at once, password only
  POST /api/v1/operations/{id}/challenge            question for the key
  POST /api/v1/operations/{id}/approve              approve a protected operation
  POST /api/v1/infrastructure/servers/{id}/agent/revoke/begin   question for the key
  POST /api/v1/infrastructure/servers/{id}/agent/revoke         end the trust in an agent at once

Keys are not required for now (protected_settings.keys_required). Until then the
last two actions are also accepted with an empty body: the password, entered
before with /auth/confirm, is the approval. The database decides which is allowed.

A key works only after it was confirmed: by the own working key, by a Super
Administrator if the owner has none, or by root on Central (security_admin.py).
"""

from __future__ import annotations

import logging
from typing import Annotated, Any, Literal
from collections.abc import Callable
from uuid import UUID

import psycopg
from fastapi import Body, FastAPI, Header
from fastapi.exceptions import RequestValidationError
from fido2 import cbor
from fido2.utils import websafe_decode
from pydantic import AfterValidator, BaseModel, Field, ValidationError

import security_keys
from protected_operations import answer_refusal, central_allows, refusal, run_request

logger = logging.getLogger("serverguard.security_keys")


def _decode(value: str) -> bytes:
    try:
        return websafe_decode(value)
    except Exception as error:
        raise ValueError("base64url is expected") from error


Binary = Annotated[str, Field(min_length=1, max_length=16384, pattern=r"^[A-Za-z0-9_-]+$"), AfterValidator(_decode)]


class RegisterBegin(BaseModel):
    kind: Literal["primary", "backup"]
    label: str = Field(default="", max_length=128)


class RegisterFinish(BaseModel):
    challenge_id: UUID
    client_data: Binary
    attestation_object: Binary


class Assertion(BaseModel):
    challenge_id: UUID
    credential_id: Binary
    authenticator_data: Binary
    client_data: Binary
    signature: Binary


def parse_assertion(body: dict[str, Any]) -> Assertion | None:
    """The answer of a key, or None for an approval with the password."""
    if not body:
        return None
    try:
        return Assertion.model_validate(body)
    except ValidationError as error:
        raise RequestValidationError(error.errors(include_input=False, include_context=False)) from error


class RevokeKey(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


KEYS = """SELECT k.public_id, u.public_id, u.username, k.kind, k.label, m.name, k.fingerprint, k.created_at,
                 k.confirmed_at, k.last_used_at, k.vouched, m.disabled_at IS NOT NULL, u.id=%(user)s
          FROM security_keys k JOIN users u ON u.id=k.user_id JOIN security_key_models m ON m.aaguid=k.aaguid
          WHERE k.revoked_at IS NULL AND (u.id=%(user)s OR EXISTS (
              SELECT 1 FROM users s WHERE s.id=%(user)s AND s.is_super_admin))
          ORDER BY u.username, k.kind DESC"""


def register_security_key_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    def answer(authorization: str | None, action: Callable[[Any, dict[str, Any]], dict[str, Any]]):
        return run_request(get_database_connection, verify_token(authorization), action)

    def finish(authorization: str | None, challenge_id: UUID, code: str, action):
        """Like answer(), but a refusal spends the challenge too."""
        payload = verify_token(authorization)

        def spend(reason: str) -> None:
            try:
                with get_database_connection() as conn, conn.cursor() as cur:
                    cur.execute("SELECT sg_challenge_fail(%s,%s,%s)", (payload["sid"], challenge_id, reason))
            except (psycopg.Error, RuntimeError, OSError):
                logger.exception("A challenge could not be ended")  # it expires by itself

        def guarded(cur, _):
            try:
                return action(cur, payload)
            except psycopg.Error as error:
                found = refusal(error)
                if found:
                    cur.connection.rollback()  # releases the challenge for spend()
                    spend(found[0])
                raise

        try:
            return run_request(get_database_connection, payload, guarded)
        except security_keys.Rejected as error:
            logger.warning("Security key rejected, user ID %s: %s", payload["sub"], error)
            spend(code)
            return answer_refusal(code, "The answer of the security key was not accepted.")

    def load_challenge(
        cur, payload: dict[str, Any], challenge_id: UUID, purpose: str, object_id: UUID | None
    ) -> tuple[str, bytes]:
        cur.execute(
            """SELECT (SELECT rp_id FROM protected_settings), challenge FROM security_challenges
                       WHERE public_id=%s AND session_id=%s AND purpose=%s AND object_id IS NOT DISTINCT FROM %s""",
            (challenge_id, payload["sid"], purpose, object_id),
        )
        row = cur.fetchone()
        if row is None:
            raise LookupError
        return row

    def check(cur, payload: dict[str, Any], data: Assertion, purpose: str, object_id: UUID) -> tuple[Any, ...]:
        """Check the signature. Returns the parameters for the function of the database."""
        rp_id, challenge = load_challenge(cur, payload, data.challenge_id, purpose, object_id)
        cur.execute(
            "SELECT public_key FROM security_keys WHERE credential_id=%s AND user_id=%s",
            (data.credential_id, int(payload["sub"])),
        )
        row = cur.fetchone()
        if row is None:
            raise security_keys.Rejected("This is not a key of the user.")
        security_keys.check_assertion(
            rp_id, challenge, data.credential_id, row[0], data.authenticator_data, data.client_data, data.signature
        )
        return (
            payload["sid"],
            data.challenge_id,
            data.credential_id,
            data.authenticator_data,
            data.client_data,
            data.signature,
        )

    # ------------------------------------------------------------------ keys

    @app.get("/api/v1/security-keys")
    def list_keys(authorization: str | None = Header(default=None)):
        def action(cur, payload):
            def moment(value):
                return value.timestamp() if value else None

            cur.execute("""SELECT keys_required, EXISTS (SELECT 1 FROM security_key_models WHERE disabled_at IS NULL)
                           FROM protected_settings""")
            required, models_allowed = cur.fetchone()
            cur.execute(KEYS, {"user": int(payload["sub"])})
            return {
                "required": required,
                "available": required or models_allowed,
                "security_keys": [
                    {
                        "id": str(key),
                        "administrator_id": str(owner),
                        "username": name,
                        "kind": kind,
                        "label": label,
                        "model": model,
                        "fingerprint": fingerprint,
                        "created_at": moment(created),
                        "confirmed_at": moment(confirmed),
                        "last_used_at": moment(used),
                        "vouched": vouched,
                        "model_disabled": disabled,
                        "own": own,
                    }
                    for key, owner, name, kind, label, model, fingerprint, created, confirmed, used, vouched, disabled, own in cur.fetchall()
                ],
            }

        return answer(authorization, action)

    @app.post("/api/v1/security-keys/register/begin")
    def register_begin(data: RegisterBegin, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute(
                "SELECT sg_key_register_begin(%s,%s,%s)", (payload["sid"], data.kind, data.label.replace("\x00", ""))
            )
            return security_keys.registration_options(cur.fetchone()[0])

        return answer(authorization, action)

    @app.post("/api/v1/security-keys/register/finish")
    def register_finish(data: RegisterFinish, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            rp_id, challenge = load_challenge(cur, payload, data.challenge_id, "register", None)
            found = security_keys.check_registration(
                rp_id, challenge, security_keys.load_models(cur), data.client_data, data.attestation_object
            )
            credential = found.credential_data
            cur.execute(
                "SELECT sg_key_register_finish(%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    payload["sid"],
                    data.challenge_id,
                    data.client_data,
                    bytes(credential.credential_id),
                    cbor.encode(credential.public_key),
                    UUID(bytes=bytes(credential.aaguid)),
                    found.counter,
                    data.attestation_object,
                ),
            )
            key = cur.fetchone()[0]
            cur.execute("SELECT fingerprint FROM security_keys WHERE public_id=%s", (key,))
            return {"security_key": {"id": str(key), "fingerprint": cur.fetchone()[0], "confirmed": False}}

        return finish(authorization, data.challenge_id, "registration_invalid", action)

    @app.post("/api/v1/security-keys/{key}/confirm/begin")
    def confirm_begin(key: UUID, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute("SELECT sg_key_confirm_begin(%s,%s)", (payload["sid"], key))
            return security_keys.assertion_options(cur.fetchone()[0])

        return answer(authorization, action)

    @app.post("/api/v1/security-keys/{key}/confirm/finish")
    def confirm_finish(key: UUID, data: Assertion, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute(
                "SELECT sg_key_confirm_finish(%s,%s,%s,%s,%s,%s)", check(cur, payload, data, "confirm_key", key)
            )
            return {"security_key": {"id": str(key), "confirmed": True}}

        return finish(authorization, data.challenge_id, "signature_invalid", action)

    @app.post("/api/v1/security-keys/{key}/revoke")
    def revoke(key: UUID, data: RevokeKey, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute("SELECT sg_key_revoke(%s,%s,%s)", (payload["sid"], key, data.reason.replace("\x00", "")))
            return {"cancelled_operations": cur.fetchone()[0]}

        return answer(authorization, action)

    # ------------------------------------------------------------- approvals

    @app.post("/api/v1/operations/{operation}/challenge")
    def approval_begin(operation: UUID, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute("SELECT sg_approval_begin(%s,%s)", (payload["sid"], operation))
            return security_keys.assertion_options(cur.fetchone()[0])

        return answer(authorization, action)

    @app.post("/api/v1/operations/{operation}/approve")
    def approve(
        operation: UUID, body: dict[str, Any] = Body(default={}), authorization: str | None = Header(default=None)
    ):
        data = parse_assertion(body)

        def action(cur, payload):
            if data is None:
                cur.execute("SELECT sg_approval_password(%s,%s)", (payload["sid"], operation))
            else:
                cur.execute(
                    "SELECT sg_approval_finish(%s,%s,%s,%s,%s,%s)", check(cur, payload, data, "approve", operation)
                )
            return {"operation": {"id": str(operation), "status": cur.fetchone()[0]}}

        if data is None:
            return answer(authorization, action)
        return finish(authorization, data.challenge_id, "signature_invalid", action)

    # ---------------------------------------------------------------- agents

    def check_server(cur, payload: dict[str, Any], server: UUID) -> None:
        """The check of Central itself, after the one in the database."""
        cur.execute("SELECT id FROM servers WHERE public_id=%s", (server,))
        row = cur.fetchone()
        if row is None or not central_allows(cur, int(payload["sub"]), "server", row[0]):
            raise LookupError  # undoes everything

    @app.post("/api/v1/infrastructure/servers/{server}/agent/revoke/begin")
    def revoke_agent_begin(server: UUID, authorization: str | None = Header(default=None)):
        def action(cur, payload):
            cur.execute("SELECT sg_agent_revoke_begin(%s,%s)", (payload["sid"], server))
            question = cur.fetchone()[0]
            check_server(cur, payload, server)
            return security_keys.assertion_options(question)

        return answer(authorization, action)

    @app.post("/api/v1/infrastructure/servers/{server}/agent/revoke")
    def revoke_agent(
        server: UUID, body: dict[str, Any] = Body(default={}), authorization: str | None = Header(default=None)
    ):
        data = parse_assertion(body)

        def action(cur, payload):
            if data is None:
                cur.execute("SELECT sg_agent_revoke_password(%s,%s)", (payload["sid"], server))
            else:
                cur.execute(
                    "SELECT sg_agent_revoke_finish(%s,%s,%s,%s,%s,%s)",
                    check(cur, payload, data, "revoke_agent", server),
                )
            check_server(cur, payload, server)
            return {"message": "The agent was revoked."}

        if data is None:
            return answer(authorization, action)
        return finish(authorization, data.challenge_id, "signature_invalid", action)
