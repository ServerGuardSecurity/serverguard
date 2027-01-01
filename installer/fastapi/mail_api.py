#!/usr/bin/env python3
"""Outgoing mail of each company, for Super Administrators only.

Every request is limited to a company the caller belongs to; the identifiers
sent by the client prove nothing. The application password is stored encrypted
and is never part of an answer or of the journal.
"""

from __future__ import annotations

import logging
import os
import re
import smtplib
import socket
import ssl
import time
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any
from uuid import UUID

import psycopg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, Header, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from psycopg.types.json import Jsonb

from audit_logger import audit

logger = logging.getLogger("serverguard.mail")

PREFIX = "/api/v1/admin/mail"
# Per network operation. The client and nginx wait 60 seconds for the whole request.
SMTP_TIMEOUT = 10
# A message to many stops here, so that the answer still reaches the client.
SENDING_TIME = 40
ADDRESS = re.compile(r"[^@\s<>()\[\],;:\"\\]+@[^@\s<>()\[\],;:\"\\]+\.[^@\s<>()\[\],;:\"\\]+")
HOST = re.compile(r"[A-Za-z0-9._:-]{1,253}")
PRINTABLE_ASCII = re.compile(r"[\x20-\x7e]+")

# A user belongs to a company through an active membership. Administrators
# created by an invitation have no membership at all: like every object without
# one, they belong to the main company.
MEMBER = """(
    EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id=o.id AND m.user_id=u.id
            AND m.membership_status='active')
    OR (o.id = (SELECT id FROM organizations WHERE deleted_at IS NULL AND status='active' ORDER BY id LIMIT 1)
        AND NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.user_id=u.id))
)"""
ACTIVE_USER = "u.is_active AND u.status='active' AND u.deleted_at IS NULL"
ACTIVE_ORGANIZATION = "o.deleted_at IS NULL AND o.status='active'"
ROLES = """ARRAY(SELECT LOWER(r.code) FROM user_roles ur JOIN roles r ON r.id=ur.role_id
                 WHERE ur.user_id=u.id AND ur.revoked_at IS NULL AND r.archived_at IS NULL
                   AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
                 UNION SELECT 'super_admin' WHERE u.is_super_admin)"""


class CompanyRequest(BaseModel):
    organization_id: UUID | None = None


class MailSettings(CompanyRequest):
    # Checked by validate_settings(), which never repeats what was sent.
    sender_address: str = ""
    smtp_host: str = ""
    smtp_port: int = 0
    security: str = ""
    login: str = ""
    password: str = ""  # empty: keep the stored one


class MailMessage(CompanyRequest):
    # Exactly one of the three says who receives the message.
    recipient_id: UUID | None = None
    role: str = ""  # code of a role: everybody who has it
    everyone: bool = False
    subject: str = ""
    body: str = ""


class Refused(Exception):
    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.content = {"success": False, "message": message, **extra}


def _cipher(secret: str) -> AESGCM:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"serverguard:mail-password:v1")
    return AESGCM(key.derive(secret.encode("utf-8")))


def _bound_to(organization_id: int) -> bytes:
    """A stored password copied to another company cannot be decrypted."""
    return f"organization:{organization_id}".encode("ascii")


def encrypt_password(secret: str, organization_id: int, password: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + _cipher(secret).encrypt(nonce, password.encode("utf-8"), _bound_to(organization_id))


def decrypt_password(secret: str, organization_id: int, stored: bytes) -> str:
    try:
        return _cipher(secret).decrypt(stored[:12], stored[12:], _bound_to(organization_id)).decode("utf-8")
    except (InvalidTag, ValueError):
        raise Refused(409, "The saved password cannot be read. Enter it again and save.") from None


def validate_settings(data: MailSettings) -> dict[str, Any]:
    sender = data.sender_address.strip()
    host = data.smtp_host.strip()
    login = data.login.strip()
    if len(sender) > 320 or not ADDRESS.fullmatch(sender):
        raise Refused(422, "Enter a valid sender address.")
    if not HOST.fullmatch(host):
        raise Refused(422, "Enter a valid SMTP host.")
    if not 1 <= data.smtp_port <= 65535:
        raise Refused(422, "Enter a port from 1 to 65535.")
    if data.security not in ("ssl", "starttls"):
        raise Refused(422, "Choose the encryption type.")
    if len(login) > 320 or not PRINTABLE_ASCII.fullmatch(login):
        raise Refused(422, "Enter the SMTP login in Latin characters.")
    if data.password and (len(data.password) > 512 or not PRINTABLE_ASCII.fullmatch(data.password)):
        raise Refused(422, "The application password may contain only Latin characters.")
    return {
        "sender_address": sender,
        "smtp_host": host,
        "smtp_port": data.smtp_port,
        "security": data.security,
        "login": login,
    }


def smtp_refusal(error: Exception) -> Refused:
    """What went wrong, without the text of the SMTP server: it may repeat what was sent to it."""
    # The order matters: all of these are subclasses of OSError.
    reasons: tuple[tuple[type[Exception], str], ...] = (
        (smtplib.SMTPAuthenticationError, "The SMTP server rejected the login or application password."),
        (smtplib.SMTPSenderRefused, "The SMTP server rejected the sender address."),
        (smtplib.SMTPRecipientsRefused, "The SMTP server rejected the recipient address."),
        (smtplib.SMTPDataError, "The SMTP server rejected the message."),
        (smtplib.SMTPNotSupportedError, "The SMTP server does not support the selected encryption or sign-in."),
        (smtplib.SMTPServerDisconnected, "The SMTP server closed the connection. Check the encryption type and port."),
        (smtplib.SMTPException, "The SMTP server refused the request."),
        (ssl.SSLCertVerificationError, "The certificate of the SMTP server is not trusted."),
        (ssl.SSLError, "The encrypted connection failed. Check the encryption type and port."),
        (socket.gaierror, "The SMTP server name was not found."),
        (TimeoutError, "The SMTP server did not answer in time."),
        (OSError, "Could not connect to the SMTP server. Check the host and port."),
    )
    message = next((text for kind, text in reasons if isinstance(error, kind)), "Could not send the message.")
    code = getattr(error, "smtp_code", None)
    logger.warning("SMTP failure: %s, code %s", type(error).__name__, code)
    return Refused(502, message, **({"smtp_code": code} if isinstance(code, int) and code > 0 else {}))


def deliver(settings: dict[str, Any], password: str, messages: list[EmailMessage]) -> list[str]:
    """Connect, encrypt, sign in and send each message. Returns who did not get one.

    Raises Refused only when nothing was sent: then it says why.
    """
    context = ssl.create_default_context()
    host, port = settings["smtp_host"], settings["smtp_port"]
    server: smtplib.SMTP
    sent, failed = 0, []
    refusal: Exception | None = None
    try:
        if settings["security"] == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT)
        try:
            if settings["security"] == "starttls":
                server.starttls(context=context)  # raises instead of continuing unencrypted
            server.login(settings["login"], password)
            if not messages:
                server.noop()
            deadline = time.monotonic() + SENDING_TIME
            for message in messages:
                if time.monotonic() > deadline:
                    failed.append(message["To"])
                    continue
                try:
                    server.send_message(message)
                    sent += 1
                except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as error:
                    refusal = error  # the others may still get theirs
                    failed.append(message["To"])
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                server.close()  # the result is already known
    except (OSError, ValueError) as error:  # SMTPException is an OSError
        if not sent:
            raise smtp_refusal(error) from None
        smtp_refusal(error)  # only journalled: some messages have gone
        left = messages[sent + len(failed) :]
        return [str(address) for address in failed + [message["To"] for message in left]]
    if messages and not sent:
        raise smtp_refusal(refusal or TimeoutError())
    return [str(address) for address in failed]


def compose(sender: str, recipient: str, subject: str, body: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2])
    message.set_content(body)
    return message


def register_mail_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    require_super_admin: Callable[[str | None], tuple[Any, Any]],
    secret: Callable[[], str],
) -> None:
    @app.exception_handler(RequestValidationError)
    async def hide_sent_values(request: Request, error: RequestValidationError):
        # The usual answer repeats the request, which here holds a password.
        if request.url.path.startswith(PREFIX):
            return JSONResponse(status_code=422, content={"success": False, "message": "The request is invalid."})
        return await request_validation_exception_handler(request, error)

    def answer(authorization: str | None, action: Callable[[dict[str, Any]], dict[str, Any]]):
        try:
            user, denied = require_super_admin(authorization)
            if denied is not None:
                if denied.status_code == 403:
                    raise Refused(403, "Only a Super Administrator may use email.")
                return denied
            return {"success": True, **action(user)}
        except Refused as refused:
            return JSONResponse(status_code=refused.status, content=refused.content)
        except psycopg.errors.UndefinedTable:
            return JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "message": "The database is not updated to 1.8.0. Run migrate.py on Central.",
                },
            )
        except (psycopg.Error, RuntimeError, OSError):
            logger.exception("Mail request failed")
            return JSONResponse(
                status_code=503, content={"success": False, "message": "The service is temporarily unavailable."}
            )

    def companies(cur, user_id: int) -> list[tuple[int, str, str]]:
        cur.execute(
            f"""SELECT o.id, o.public_id::text, o.name FROM organizations o JOIN users u ON u.id=%s
            WHERE {ACTIVE_ORGANIZATION} AND {MEMBER} ORDER BY o.id""",
            (user_id,),
        )
        return cur.fetchall()

    def company(cur, user_id: int, requested: UUID | None) -> tuple[int, str, str]:
        """The requested company of the caller. A foreign one looks as if it did not exist."""
        for found in companies(cur, user_id):
            if requested is None or found[1] == str(requested):
                return found
        raise Refused(404, "The company was not found.")

    def stored_settings(cur, organization_id: int) -> tuple[dict[str, Any], bytes, str] | None:
        cur.execute(
            """SELECT sender_address, smtp_host, smtp_port, security, smtp_login, password_encrypted,
                      EXTRACT(EPOCH FROM updated_at)::bigint
            FROM organization_mail_settings WHERE organization_id=%s""",
            (organization_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        settings = dict(zip(("sender_address", "smtp_host", "smtp_port", "security", "login"), row[:5], strict=True))
        return settings, bytes(row[5]), row[6]

    def ready_settings(cur, organization_id: int) -> tuple[dict[str, Any], str]:
        found = stored_settings(cur, organization_id)
        if found is None:
            raise Refused(409, "Save the mail settings of the company first.")
        return found[0], decrypt_password(secret(), organization_id, found[1])

    def record(user: dict[str, Any], action: str, organization: str, success: bool, details: dict[str, Any]) -> None:
        audit.event(
            "mail", action, user=user["username"], success=success, details={"organization": organization, **details}
        )
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT sg_audit(%s::bigint,%s,'organization',%s,%s,%s)",
                (user["id"], "mail." + action, organization, "success" if success else "failure", Jsonb(details)),
            )

    @app.get(PREFIX + "/settings")
    def read_settings(organization: UUID | None = None, authorization: str | None = Header(default=None)):
        def action(user):
            with get_database_connection() as conn, conn.cursor() as cur:
                found = companies(cur, user["id"])
                current = company(cur, user["id"], organization)
                stored = stored_settings(cur, current[0])
            return {
                "organizations": [{"id": public_id, "name": name} for _, public_id, name in found],
                "organization_id": current[1],
                "settings": None if stored is None else {**stored[0], "password_set": True, "updated_at": stored[2]},
            }

        return answer(authorization, action)

    @app.put(PREFIX + "/settings")
    def save_settings(data: MailSettings, authorization: str | None = Header(default=None)):
        def action(user):
            values = validate_settings(data)
            with get_database_connection() as conn, conn.cursor() as cur:
                organization_id, public_id, _ = company(cur, user["id"], data.organization_id)
                stored = stored_settings(cur, organization_id)
                if data.password:
                    encrypted = encrypt_password(secret(), organization_id, data.password)
                elif stored is not None:
                    encrypted = stored[1]
                else:
                    raise Refused(422, "Enter the application password.")
                cur.execute(
                    """INSERT INTO organization_mail_settings (organization_id, sender_address, smtp_host,
                           smtp_port, security, smtp_login, password_encrypted, updated_by)
                    VALUES (%(organization)s,%(sender_address)s,%(smtp_host)s,%(smtp_port)s,%(security)s,
                            %(login)s,%(encrypted)s,%(user)s)
                    ON CONFLICT (organization_id) DO UPDATE SET sender_address=EXCLUDED.sender_address,
                        smtp_host=EXCLUDED.smtp_host, smtp_port=EXCLUDED.smtp_port, security=EXCLUDED.security,
                        smtp_login=EXCLUDED.smtp_login, password_encrypted=EXCLUDED.password_encrypted,
                        updated_by=EXCLUDED.updated_by, updated_at=NOW()""",
                    {**values, "organization": organization_id, "encrypted": encrypted, "user": user["id"]},
                )
            record(user, "settings_saved", public_id, True, {**values, "secret_changed": bool(data.password)})
            return {"message": "Mail settings saved."}

        return answer(authorization, action)

    def use_server(user, organization: UUID | None, action_name: str, recipients: list[str], subject: str, body: str):
        """Connect with the stored settings; send each recipient a message of their own."""
        with get_database_connection() as conn, conn.cursor() as cur:
            organization_id, public_id, _ = company(cur, user["id"], organization)
            settings, password = ready_settings(cur, organization_id)
        # No database connection is held while the SMTP server is slow.
        messages = [compose(settings["sender_address"], address, subject, body) for address in recipients]
        details: dict[str, Any] = {"smtp_host": settings["smtp_host"]}
        if recipients:
            details["recipients"] = recipients
        try:
            failed = deliver(settings, password, messages)
        except Refused:
            record(user, action_name, public_id, False, details)
            raise
        record(user, action_name, public_id, True, {**details, "not_sent": failed} if failed else details)
        return failed

    def people(cur, organization_id: int) -> list[dict[str, Any]]:
        """Administrators of the company who can receive mail."""
        cur.execute(
            f"""SELECT u.public_id::text, u.first_name, u.last_name, u.username, u.email, {ROLES}
            FROM users u JOIN organizations o ON o.id=%s
            WHERE {ACTIVE_USER} AND {MEMBER}
            ORDER BY u.first_name, u.last_name, u.username""",
            (organization_id,),
        )
        return [
            {
                "id": public_id,
                "name": f"{first or ''} {last or ''}".strip() or username,
                "email": email.strip(),
                "roles": sorted(roles),
            }
            for public_id, first, last, username, email, roles in cur.fetchall()
            if ADDRESS.fullmatch((email or "").strip())
        ]

    @app.post(PREFIX + "/check")
    def check_connection(data: CompanyRequest, authorization: str | None = Header(default=None)):
        def action(user):
            use_server(user, data.organization_id, "connection_checked", [], "", "")
            return {"message": "Connection successful: the server accepted the login and password."}

        return answer(authorization, action)

    @app.post(PREFIX + "/test")
    def send_test_message(data: CompanyRequest, authorization: str | None = Header(default=None)):
        def action(user):
            with get_database_connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT email FROM users WHERE id=%s", (user["id"],))
                address = (cur.fetchone()[0] or "").strip()
            if not ADDRESS.fullmatch(address):
                raise Refused(409, "Your account has no valid email address.")
            use_server(
                user,
                data.organization_id,
                "test_sent",
                [address],
                "ServerGuard: тестовое письмо",
                "Это тестовое письмо ServerGuard. Настройки почты компании работают.",
            )
            return {"message": "Test message sent.", "recipient": address}

        return answer(authorization, action)

    @app.get(PREFIX + "/recipients")
    def list_recipients(organization: UUID | None = None, authorization: str | None = Header(default=None)):
        def action(user):
            with get_database_connection() as conn, conn.cursor() as cur:
                found = people(cur, company(cur, user["id"], organization)[0])
                cur.execute("SELECT LOWER(code), name FROM roles WHERE archived_at IS NULL ORDER BY id")
                names = dict(cur.fetchall())
            # Only roles that somebody of this company has.
            held = {code for person in found for code in person["roles"]}
            return {
                "recipients": found,
                "roles": [{"code": code, "name": name} for code, name in names.items() if code in held],
            }

        return answer(authorization, action)

    @app.post(PREFIX + "/send")
    def send_message(data: MailMessage, authorization: str | None = Header(default=None)):
        def action(user):
            subject = data.subject.strip()
            if not subject or len(subject) > 200 or not subject.isprintable():
                raise Refused(422, "Enter a subject of up to 200 characters on one line.")
            if not data.body.strip() or len(data.body) > 20000 or "\x00" in data.body:
                raise Refused(422, "Enter a message of up to 20000 characters.")
            role = data.role.strip().lower()
            if (data.recipient_id is not None) + bool(role) + data.everyone != 1:
                raise Refused(422, "Choose who receives the message.")
            with get_database_connection() as conn, conn.cursor() as cur:
                organization_id, public_id, _ = company(cur, user["id"], data.organization_id)
                chosen = [
                    person["email"]
                    for person in people(cur, organization_id)
                    if data.everyone or role in person["roles"] or person["id"] == str(data.recipient_id)
                ]
            if not chosen:
                raise Refused(404, "The recipient was not found.")
            chosen = list(dict.fromkeys(chosen))  # one message per address
            failed = use_server(user, UUID(public_id), "message_sent", chosen, subject, data.body)
            return {
                "message": "Message sent.",
                "sent": [address for address in chosen if address not in failed],
                "failed": failed,
            }

        return answer(authorization, action)
