#!/usr/bin/env python3
"""ServerGuard Central Authentication and Server Statistics API."""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import shutil
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError
from fastapi import FastAPI, Header, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, Field

import access_model
import audit_trail
import permission_registry
import lifecycle
import request_guard
import sessions
from audit_logger import audit, configure_console_logging, request_id
from certificate import certificate_pins
from network_monitor import collect_network_statistics
from infrastructure_api import register_infrastructure_routes
from relay_v2_api import configured_key_directory
import rbac
from mail_api import register_mail_routes
from viewer_api import register_viewer_routes
from admin_management_api import load_registrations, register_admin_management_routes
from notifications import record_event, record_login, register_notification_routes
from protected_operations import block, install_refusal_handler
from protected_operations_api import register_protected_operation_routes
from security_keys_api import register_security_key_routes
from audit_api import register_audit_routes
from incidents_api import register_incident_routes
from infrastructure_edit_api import register_infrastructure_edit_routes
from maintenance_api import register_maintenance_routes
from reports_api import register_report_routes
from access_api import register_access_routes
from ssh_api import register_ssh_routes
from server_operations_api import register_server_operation_routes
from database_api import register_database_routes
from access_requests_api import register_access_request_routes
from roles_api import register_role_routes
from security_policies_api import register_policy_routes

CONFIG_FILE = Path("/etc/serverguard/database.env")
# Wrong passwords for one account from one address (or within a signed-in session).
# Counted per address: whoever knows a login name must not be able to lock its owner out.
MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 15
# Failed sign-ins from one address before it has to wait.
MAX_FAILED_ATTEMPTS_PER_IP = 20
# Wrong passwords for one account from all addresses together: a brute force
# from many addresses. Then the account waits as well, whoever signs in.
MAX_FAILED_ATTEMPTS_PER_ACCOUNT = 50

configure_console_logging()
logger = logging.getLogger("serverguard.auth")

# Accepted from clients and agents to follow one operation through the logs.
REQUEST_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{8,64}")
# Successful routine calls are not journaled: agents make them every few seconds.
ROUTINE_PATHS = frozenset(
    {"/health", "/api/v1/agents/heartbeat", "/api/v1/agents/telemetry", "/api/v1/agents/connections"}
)

app = FastAPI(
    title="ServerGuard Central Authentication API",
    version="1.8.0",
    # The description of all routes is of no use to clients, only to attackers.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifecycle.lifespan,
)

# Before the audit middleware, so that refused requests are journaled too.
request_guard.register_request_guard(
    app,
    # Both are defined further down in this module.
    get_database_connection=lambda: get_database_connection(),  # noqa: PLW0108
    verify_token=lambda header: verify_token(header),  # noqa: PLW0108
)

install_refusal_handler(app)

password_hasher = PasswordHasher()
DUMMY_PASSWORD_HASH = password_hasher.hash("ServerGuard-Dummy-Password-Not-For-Use-2026")


@app.middleware("http")
async def audit_http_middleware(request: Request, call_next):
    """Логирует HTTP-запросы: кто, откуда, куда, какой статус."""
    incoming = request.headers.get("x-request-id", "")
    current = incoming if REQUEST_ID_PATTERN.fullmatch(incoming) else uuid.uuid4().hex
    token = request_id.set(current)
    trail = audit_trail.begin(
        audit.client_ip(request), request.headers.get("user-agent", ""), request.method, request.url.path
    )
    try:
        response = await _journal_request(request, call_next)
        if response.status_code == 403:
            payload = await run_in_threadpool(verify_token, request.headers.get("authorization"))
            if payload is not None:
                await run_in_threadpool(
                    audit_trail.record_denial, get_database_connection, int(payload["sub"]), response.status_code
                )
    finally:
        audit_trail.end(trail)
        request_id.reset(token)
    response.headers["X-Request-ID"] = current
    return response


async def _journal_request(request: Request, call_next):
    started = time.perf_counter()
    ip = audit.client_ip(request)
    user = signed_username(request.headers.get("authorization"))
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        audit.event(
            "errors",
            "unhandled_exception",
            user=user,
            ip=ip,
            success=False,
            level="ERROR",
            details={"method": request.method, "path": request.url.path},
        )
        raise

    if response.status_code < 400 and request.url.path in ROUTINE_PATHS:
        return response
    audit.event(
        "access",
        "http_request",
        user=user,
        ip=ip,
        success=response.status_code < 400,
        details={
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            "user_agent": request.headers.get("user-agent", ""),
        },
    )
    return response


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    # Sent by clients that can renew their session.
    device: sessions.Device | None = None


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)
    confirm_new_password: str = Field(min_length=12, max_length=256)


class AccessGrant(BaseModel):
    """One access grant. Access to a node includes everything below it."""

    scope: Literal["global", "data_center", "network_zone", "server_group", "server"]
    target_id: str | None = None


class InvitationRole(BaseModel):
    role_code: str = Field(min_length=1, max_length=128)
    expires_at: AwareDatetime | None = None
    reason: str | None = Field(default=None, max_length=1000)
    access_grants: list[AccessGrant] = Field(default_factory=list, max_length=500)


class InvitationDeny(BaseModel):
    """An exception: nothing (or only these permissions) on this node, for one role or all."""

    scope: Literal["data_center", "network_zone", "server_group", "server"]
    target_id: str
    role_code: str | None = None  # None: for every role of the new administrator
    permissions: list[str] | None = Field(default=None, max_length=100)


class AdminInvitationCreateRequest(BaseModel):
    first_name: str = Field(min_length=1, max_length=128)
    last_name: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=3, max_length=320)
    role_code: str = Field(min_length=1, max_length=128)
    # End of the role itself (required for a role limited in time), not of the invitation.
    role_expires_at: AwareDatetime | None = None
    role_reason: str | None = Field(default=None, max_length=1000)
    expires_in_minutes: int | None = Field(default=15)
    access_grants: list[AccessGrant] = Field(default_factory=list, max_length=500)
    # Since 1.13.0 (the wizard of the Desktop): more roles, each with its own
    # access, and exceptions. With more roles every role gets only its own
    # access: access_grants then belong to the first role alone.
    additional_roles: list[InvitationRole] = Field(default_factory=list, max_length=10)
    denies: list[InvitationDeny] = Field(default_factory=list, max_length=200)


class InvitationVerifyRequest(BaseModel):
    token: str = Field(min_length=10, max_length=256)


def load_database_config():
    if not CONFIG_FILE.is_file():
        raise RuntimeError("Database configuration file not found.")

    config = {}
    for raw_line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip()

    required = (
        "SERVERGUARD_DB_HOST",
        "SERVERGUARD_DB_PORT",
        "SERVERGUARD_DB_NAME",
        "SERVERGUARD_DB_USER",
        "SERVERGUARD_DB_PASSWORD",
        "SERVERGUARD_AUTH_SECRET",
    )

    for key in required:
        if not config.get(key):
            raise RuntimeError(f"Missing configuration: {key}")

    if len(config["SERVERGUARD_AUTH_SECRET"]) < 32:
        raise RuntimeError("SERVERGUARD_AUTH_SECRET must contain at least 32 characters.")

    return config


def get_database_connection():
    config = load_database_config()
    return psycopg.connect(
        host=config["SERVERGUARD_DB_HOST"],
        port=int(config["SERVERGUARD_DB_PORT"]),
        dbname=config["SERVERGUARD_DB_NAME"],
        user=config["SERVERGUARD_DB_USER"],
        password=config["SERVERGUARD_DB_PASSWORD"],
        sslmode=config.get("SERVERGUARD_DB_SSLMODE", "disable"),
        connect_timeout=5,
    )


def get_public_api_url(config) -> str:
    url = config.get("SERVERGUARD_PUBLIC_API_URL", "").strip().rstrip("/")
    if not url.startswith("https://"):
        raise RuntimeError("SERVERGUARD_PUBLIC_API_URL is not configured.")
    return url


def get_tls_pin(config) -> str:
    """SHA-256 certificate fingerprint in lowercase hexadecimal."""
    return certificate_pins(config)["current"] or ""


def ensure_default_organization() -> None:
    """Ensure the first ServerGuard organization exists and admins belong to it."""
    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT sg_ensure_organization()")
        logger.info("Default ServerGuard organization verified.")
    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Could not ensure the default ServerGuard organization.")
        raise


def clean_up_security_records() -> None:
    """Never raises: signing in must not depend on it."""
    for clean_up in (sessions.clean_up, request_guard.clean_up):
        try:
            with get_database_connection() as conn, conn.cursor() as cur:
                clean_up(cur)
        except psycopg.Error:
            logger.exception("Old security records were not removed")


def initialize_serverguard_organization():
    # Создаёт папку логов ГГГГ-ММ-ДД_ЧЧ-ММ-СС автоматически.
    session = audit.start()
    logger.info("ServerGuard Central %s starting; audit log folder: %s", app.version, session)
    try:
        config = load_database_config()
    except RuntimeError:
        logger.critical("Configuration %s cannot be used", CONFIG_FILE, exc_info=True)
        raise
    # Names and addresses only: the file also holds the database password and the token secret.
    logger.info(
        "Configuration %s loaded: database %s on %s:%s, ssl %s, public URL %s",
        CONFIG_FILE,
        config["SERVERGUARD_DB_NAME"],
        config["SERVERGUARD_DB_HOST"],
        config["SERVERGUARD_DB_PORT"],
        config.get("SERVERGUARD_DB_SSLMODE", "disable"),
        config.get("SERVERGUARD_PUBLIC_API_URL", "not set"),
    )
    audit.event(
        "system",
        "server_started",
        success=True,
        details={"log_folder": session.name, "version": app.version},
    )
    try:
        ensure_default_organization()
        clean_up_security_records()
    except Exception as exc:
        audit.event(
            "errors",
            "startup_failed",
            success=False,
            level="ERROR",
            details={"error": type(exc).__name__},
        )
        raise


def audit_shutdown():
    logger.info("ServerGuard Central stopping")
    audit.event("system", "server_stopped", success=True)


lifecycle.on_startup(app, initialize_serverguard_organization)
lifecycle.on_shutdown(app, audit_shutdown)


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def issue_token(user_id, username, session_id, lifetime):
    """Access token of a session. Returns (token, expiration time)."""
    secret = load_database_config()["SERVERGUARD_AUTH_SECRET"]
    issued = int(time.time())
    expires = issued + lifetime
    payload = {
        "sub": str(user_id),
        "username": username,
        "iat": issued,
        "exp": expires,
        "iss": "ServerGuard Central",
        "sid": session_id,
    }
    encoded = base64url_encode(
        json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    )
    signature = hmac.new(
        secret.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded}.{base64url_encode(signature)}", expires


def read_signed_token(authorization: str | None) -> dict | None:
    """Contents of an authentic, unexpired token. Does not look at the session."""
    if not authorization:
        return None
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token:
        return None
    try:
        encoded_payload, encoded_signature = token.split(".", 1)
        expected_signature = hmac.new(
            load_database_config()["SERVERGUARD_AUTH_SECRET"].encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected_signature, base64url_decode(encoded_signature)):
            return None
        payload = json.loads(base64url_decode(encoded_payload).decode("utf-8"))
        if payload.get("iss") != "ServerGuard Central" or int(payload.get("exp", 0)) <= int(time.time()):
            return None
        uuid.UUID(payload["sid"])  # tokens issued before 1.6.0 have no session
        if not str(payload["sub"]).isdigit():
            return None
        return payload
    except (ValueError, TypeError, KeyError, AttributeError):
        return None  # not one of our tokens
    except (OSError, RuntimeError):
        logger.exception("Bearer token verification failed")
        return None


def signed_username(authorization: str | None) -> str | None:
    """Name for the journal. An unsigned token could contain any name."""
    payload = read_signed_token(authorization)
    return str(payload.get("username") or "") or None if payload else None


def verify_token(authorization: str | None, allow_password_change: bool = False):
    """Verify the bearer token, its session and the mandatory password-change gate.

    Returns the token contents plus "must_change_password", "renewable" (the
    session has refresh tokens) and "confirmed" (password entered recently).

    Normal API calls are rejected while must_change_password is true.
    The password-change endpoint passes allow_password_change=True so that
    a newly invited administrator can complete the first-login flow.
    """
    payload = read_signed_token(authorization)
    if payload is None:
        return None

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT u.must_change_password,
                        EXISTS (SELECT 1 FROM session_refresh_tokens t WHERE t.session_id=s.id),
                        COALESCE(s.confirmed_at > NOW() - make_interval(mins => %s), FALSE),
                        s.last_activity_at < NOW() - INTERVAL '1 minute'
                    FROM sessions s JOIN users u ON u.id=s.user_id
                    WHERE s.public_id=%s AND u.id=%s
                      AND s.status='active' AND s.expires_at > NOW()
                      AND u.is_active AND u.status='active' AND u.deleted_at IS NULL""",
                (sessions.CONFIRMATION_MINUTES, payload["sid"], int(payload["sub"])),
            )
            state = cur.fetchone()
            if state is None:
                return None
            must_change, renewable, confirmed, idle = state
            if must_change and not allow_password_change:
                return None
            if idle:
                cur.execute("UPDATE sessions SET last_activity_at=NOW() WHERE public_id=%s", (payload["sid"],))
    except (OSError, RuntimeError, psycopg.Error):
        logger.exception("Bearer token verification failed")
        return None

    return {**payload, "must_change_password": bool(must_change), "renewable": renewable, "confirmed": confirmed}


def fetch_primary_role_code(cur, user_id: int, is_super_admin: bool) -> str:
    """Code of the role whose workspace opens first, e.g. 'viewer' or 'super_admin'.

    Only valid assignments count; with several roles the one with the lowest
    workspace_rank wins. The client uses it to choose its window, nothing more:
    every request is checked again (rbac.py).

    The Viewer window has no tools at all: whoever also has a custom role with
    a permission that changes something opens the administrators' window.
    """
    roles = rbac.load_roles(cur, user_id, is_super_admin)
    if any(role.code == "viewer" for role in roles) and any(
            role.code != "viewer" and not permission_registry.is_read_only(role.permissions) for role in roles):
        roles = [role for role in roles if role.code != "viewer"]
    primary = min(roles, key=lambda role: role.rank, default=None)
    return primary.code if primary else ""


def count_failed_password(cur, user_id: int, username: str, failed_count: int) -> None:
    """Remember a wrong password and lock the account after too many."""
    cur.execute(
        """UPDATE users SET
        failed_login_count=COALESCE(failed_login_count,0)+1,
        locked_until=CASE
            WHEN COALESCE(failed_login_count,0)+1 >= %s
            THEN NOW() + (%s * INTERVAL '1 minute')
            ELSE NULL END,
        updated_at=NOW() WHERE id=%s""",
        (MAX_FAILED_ATTEMPTS, LOCK_DURATION_MINUTES, user_id),
    )
    if failed_count + 1 >= MAX_FAILED_ATTEMPTS:
        record_event(
            cur,
            "account_locked",
            "high",
            "Учётная запись заблокирована после неудачных входов",
            user_id=user_id,
            details={"username": username, "minutes": LOCK_DURATION_MINUTES},
        )


def check_password(cur, user_id: int, password: str) -> bool | None:
    """Password of a signed-in user. None while the account is locked."""
    cur.execute(
        """SELECT username, password_hash, COALESCE(failed_login_count, 0),
                  COALESCE(locked_until > NOW(), FALSE), locked_until IS NOT NULL
        FROM users WHERE id=%s FOR UPDATE""",
        (user_id,),
    )
    username, stored_hash, failed_count, locked, was_locked = cur.fetchone()
    if locked:
        return None
    if was_locked:  # the lock is over: start counting again
        cur.execute("UPDATE users SET failed_login_count=0, locked_until=NULL WHERE id=%s", (user_id,))
        failed_count = 0
    try:
        password_hasher.verify(stored_hash, password)
    except VerifyMismatchError:
        count_failed_password(cur, user_id, username, failed_count)
        return False
    cur.execute("UPDATE users SET failed_login_count=0, locked_until=NULL WHERE id=%s", (user_id,))
    return True


def too_many_failures(cur, ip: str | None) -> bool:
    """One address tries many accounts: the lock of a single account does not help."""
    cur.execute(
        """SELECT COUNT(*) FROM login_attempts WHERE ip_address=%s AND NOT success
        AND attempted_at > NOW() - make_interval(mins => %s)""",
        (ip, LOCK_DURATION_MINUTES),
    )
    return cur.fetchone()[0] >= MAX_FAILED_ATTEMPTS_PER_IP


def account_failures(cur, username: str, ip: str | None) -> tuple[int, int]:
    """Wrong passwords for one login name since its last successful sign-in:
    (from this address, from all addresses). Does not depend on whether the
    account exists, so the answer tells nothing about it."""
    cur.execute(
        """SELECT COUNT(*) FILTER (WHERE a.ip_address = %(ip)s), COUNT(*)
        FROM login_attempts a
        WHERE a.username_or_email = %(name)s AND NOT a.success
          AND a.attempted_at > NOW() - make_interval(mins => %(minutes)s)
          AND a.attempted_at > COALESCE((SELECT MAX(s.attempted_at) FROM login_attempts s
                                         WHERE s.username_or_email = %(name)s AND s.success),
                                        '-infinity'::timestamptz)""",
        {"ip": ip, "name": attempt_name(username), "minutes": LOCK_DURATION_MINUTES},
    )
    from_address, total = cur.fetchone()
    return int(from_address), int(total)


def attempt_name(username: str) -> str:
    """Login names do not depend on case: attempts are stored in lower case."""
    return username.replace("\x00", "").strip().lower()[:320]


def invitation_is_open(cur, user_id: int, session_id: str | None = None) -> bool:
    """An administrator who has not registered yet may sign in only while the
    invitation works: not used, not replaced by a new link, not expired.

    With a session: the invitation must have worked when the session began,
    so that a password typed slowly at the last minute still counts.
    """
    cur.execute(
        """SELECT EXISTS (
            SELECT 1 FROM admin_invitations i
            WHERE i.user_id = %(user)s AND i.used_at IS NULL AND i.revoked_at IS NULL
              AND (i.expires_at IS NULL OR i.expires_at > COALESCE(
                  (SELECT s.authenticated_at FROM sessions s WHERE s.public_id = %(session)s::uuid), NOW()))
        )""",
        {"user": user_id, "session": session_id},
    )
    return bool(cur.fetchone()[0])


INVITATION_CLOSED = {
    "success": False,
    "code": "invitation_expired",
    "message": "The invitation has expired or was replaced. Ask the Super Administrator for a new link.",
}


def remember_attempt(username: str, ip: str | None, success: bool, reason: str | None = None) -> None:
    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO login_attempts (username_or_email, ip_address, success, failure_reason)
                VALUES (%s,%s,%s,%s)""",
                (attempt_name(username), ip, success, reason),
            )
    except (psycopg.Error, RuntimeError, OSError):
        logger.exception("Login attempt was not stored")


def ip_or_none(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def authenticate_user(data: LoginRequest, ip: str | None = None, user_agent: str = ""):
    username = data.username.strip()
    if not username:
        return {"success": False, "message": "Invalid username or password."}, 401

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            failures_here, failures_total = account_failures(cur, username, ip)
            if (
                too_many_failures(cur, ip)
                or failures_here >= MAX_FAILED_ATTEMPTS
                or failures_total >= MAX_FAILED_ATTEMPTS_PER_ACCOUNT
            ):
                return {
                    "success": False,
                    "code": "too_many_attempts",
                    "message": "Too many failed attempts. Try again later.",
                }, 429
            cur.execute(
                """SELECT id, username, password_hash, status, is_active,
                    is_super_admin, must_change_password, failed_login_count,
                    locked_until, deleted_at, email
                    FROM users
                    WHERE LOWER(username)=LOWER(%s)
                    LIMIT 1 FOR UPDATE""",
                (username,),
            )
            user = cur.fetchone()

            if not user:
                try:
                    password_hasher.verify(DUMMY_PASSWORD_HASH, data.password)
                except (VerifyMismatchError, VerificationError, InvalidHash):
                    pass
                return {
                    "success": False,
                    "message": "Invalid username or password.",
                }, 401

            (
                uid,
                stored_username,
                stored_hash,
                status,
                is_active,
                is_super_admin,
                must_change,
                _failed_count,
                locked_until,
                deleted_at,
                email,
            ) = user

            if locked_until is not None:
                cur.execute("SELECT NOW()")
                db_now = cur.fetchone()[0]
                if locked_until > db_now:
                    try:
                        password_hasher.verify(DUMMY_PASSWORD_HASH, data.password)
                    except (VerifyMismatchError, VerificationError, InvalidHash):
                        pass
                    return {
                        "success": False,
                        "message": "Invalid username or password.",
                    }, 401

                cur.execute(
                    """UPDATE users SET failed_login_count=0,
                        locked_until=NULL, updated_at=NOW() WHERE id=%s""",
                    (uid,),
                )

            if not is_active or status != "active" or deleted_at is not None:
                try:
                    password_hasher.verify(DUMMY_PASSWORD_HASH, data.password)
                except (VerifyMismatchError, VerificationError, InvalidHash):
                    pass
                return {
                    "success": False,
                    "message": "Invalid username or password.",
                }, 401

            # VerifyMismatchError is a VerificationError: it has to come first.
            try:
                valid = password_hasher.verify(stored_hash, data.password)
            except VerifyMismatchError:
                valid = False
            except (VerificationError, InvalidHash):
                logger.exception("Stored hash verification error for user ID %s", uid)
                return {
                    "success": False,
                    "message": "Authentication service error.",
                }, 500

            if not valid:
                # Counted in login_attempts by api_login, per address. The
                # account itself is not locked: that would lock out its owner.
                if failures_total + 1 == MAX_FAILED_ATTEMPTS_PER_ACCOUNT:
                    record_event(
                        cur,
                        "account_locked",
                        "high",
                        "Подбор пароля с разных адресов: вход в учётную запись приостановлен",
                        user_id=uid,
                        ip=ip,
                        details={
                            "username": stored_username,
                            "minutes": LOCK_DURATION_MINUTES,
                            "attempts": MAX_FAILED_ATTEMPTS_PER_ACCOUNT,
                        },
                    )
                return {
                    "success": False,
                    "message": "Invalid username or password.",
                }, 401

            # The temporary password of an invitation is worth only as much as the invitation.
            if must_change and not invitation_is_open(cur, uid):
                return INVITATION_CLOSED, 403

            cur.execute(
                """UPDATE users SET failed_login_count=0,
                    locked_until=NULL, updated_at=NOW() WHERE id=%s""",
                (uid,),
            )

            role_code = fetch_primary_role_code(cur, uid, is_super_admin)
            session = sessions.create_session(cur, uid, data.device, ip, user_agent)

        token, expires = issue_token(uid, stored_username, session["public_id"], session["lifetime"])
        logger.info("Successful authentication for user ID %s", uid)

        return {
            "success": True,
            "message": "Authentication successful.",
            "token": token,
            "token_type": "Bearer",
            "expires_at": expires,
            "expires_in": session["lifetime"],
            **({"refresh_token": session["refresh_token"]} if session["refresh_token"] else {}),
            "administrator": {
                "id": uid,
                "username": stored_username,
                "email": email or "",
                "role": role_code,
                "is_super_admin": is_super_admin,
                "must_change_password": must_change,
            },
        }, 200

    except psycopg.Error:
        logger.exception("Authentication database error")
        return {
            "success": False,
            "message": "Authentication service unavailable.",
        }, 503
    except (RuntimeError, OSError, ValueError):
        logger.exception("Authentication configuration error")
        return {
            "success": False,
            "message": "Authentication service unavailable.",
        }, 503


INVITATION_EXPIRY_OPTIONS = {5, 10, 15, 20, 25, 30, 60}

# Логин: латиница и цифры, допускаются точка, дефис и подчёркивание.
# Должен совпадать с CHECK-ограничением users_username_format_check в БД.
USERNAME_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{2,63}")


def require_super_admin(authorization: str | None):
    payload = verify_token(authorization)
    if payload is None:
        return None, JSONResponse(
            status_code=401,
            content={
                "success": False,
                "message": "Authentication token is missing or expired.",
            },
        )

    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        return None, JSONResponse(
            status_code=401,
            content={"success": False, "message": "Invalid authentication token."},
        )

    with get_database_connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, username, is_super_admin
                FROM users
                WHERE id=%s AND is_active=true AND status='active'
                AND deleted_at IS NULL
                LIMIT 1""",
            (user_id,),
        )
        user = cur.fetchone()

    if not user or not user[2]:
        return None, JSONResponse(
            status_code=403,
            content={
                "success": False,
                "message": "Only a Super Administrator may create administrators.",
            },
        )

    return {"id": user[0], "username": user[1]}, None


def require_inviter(authorization: str | None):
    """A Super Administrator, or since 1.13.0 an administrator with users.invite
    (who then gives nothing beyond their own permissions and access)."""
    payload = verify_token(authorization)
    if payload is None:
        return None, JSONResponse(status_code=401, content={"success": False,
                                                            "message": "Authentication token is missing or expired."})
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        return None, JSONResponse(status_code=401, content={"success": False, "message": "Invalid authentication token."})
    with get_database_connection() as conn, conn.cursor() as cur:
        user = rbac.load_user(cur, user_id)
        if user is None:
            return None, JSONResponse(status_code=401, content={"success": False, "message": "User is no longer active."})
        if user[2]:
            return {"id": user[0], "username": user[1], "super": True}, None
        access = rbac.build_access(cur, *user, confirmed=bool(payload.get("confirmed")))
        if access.can("users.invite"):
            return {"id": user[0], "username": user[1], "super": False}, None
    return None, JSONResponse(
        status_code=403,
        content={"success": False, "code": "permission_denied",
                 "message": "Only a Super Administrator or an administrator who may invite creates administrators."},
    )


def check_invitation_delegation(cur, creator: dict, given: list[tuple[str, list[tuple[str, Any]]]]) -> list[str]:
    """Problems with what a creator who is not a Super Administrator gives (decision В3).

    given: (role code, its nodes) for every role of the invitation."""
    if creator.get("super"):
        return []
    user = rbac.load_user(cur, creator["id"])
    if user is None:
        return ["the creator is no longer active"]
    access = rbac.build_access(cur, *user)
    problems = []
    for code, nodes in given:
        cur.execute(
            """SELECT ARRAY(SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
                             WHERE rp.role_id = r.id) FROM roles r WHERE r.code=%s AND r.organization_id IS NULL""",
            (code,),
        )
        row = cur.fetchone()
        permissions = list(row[0]) if row else []
        problems += [f"{code}: {item}" for item in access_model.check_delegation(
            access.subject, permissions, [access_model.GLOBAL if kind == "global" else (kind, ident)
                                          for kind, ident in nodes],
            access.hierarchy, access.context, "users.invite")]
    return problems


# ====================================================================
# Infrastructure access control
# ====================================================================

SCOPE_TABLES = {
    "data_center": "data_centers",
    "network_zone": "network_zones",
    "server_group": "server_groups",
    "server": "servers",
}

def resolve_access_grants(cur, grants, role_code: str):
    """Validate grants and map public ids to internal ids.

    Returns (rows, error). rows = [(scope_type, internal_id | None), ...]
    """
    if role_code == "super_admin":
        return [("global", None)], None

    if not grants:
        return None, "Select at least one data center, zone, group or server."

    rows = []
    seen = set()

    for grant in grants:
        if grant.scope == "global":
            return [("global", None)], None

        if not grant.target_id:
            return None, f"target_id is required for scope '{grant.scope}'."

        try:
            public_id = str(uuid.UUID(grant.target_id))
        except ValueError:
            return None, f"Invalid identifier for scope '{grant.scope}'."

        table = SCOPE_TABLES[grant.scope]
        cur.execute(
            f"SELECT id FROM {table} WHERE public_id=%s AND deleted_at IS NULL LIMIT 1",
            (public_id,),
        )
        found = cur.fetchone()
        if found is None:
            return None, f"{grant.scope} '{grant.target_id}' does not exist."

        key = (grant.scope, found[0])
        if key not in seen:
            seen.add(key)
            rows.append(key)

    return rows, None


def read_os_version():
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        values = {}
        for raw_line in os_release.read_text(encoding="utf-8").splitlines():
            if "=" in raw_line:
                key, value = raw_line.split("=", 1)
                values[key] = value.strip().strip('"')
        return values.get("PRETTY_NAME", platform.platform())
    return platform.platform()


def read_memory_statistics():
    values = {}
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for raw_line in meminfo.read_text(encoding="utf-8").splitlines():
            if ":" in raw_line:
                key, value = raw_line.split(":", 1)
                parts = value.strip().split()
                if parts:
                    values[key] = int(parts[0]) * 1024

    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    used = max(total - available, 0)

    return {
        "total_bytes": total,
        "used_bytes": used,
        "free_bytes": available,
    }


def get_server_statistics():
    disk_total, disk_used, disk_free = shutil.disk_usage("/")
    memory = read_memory_statistics()

    return {
        "os_version": read_os_version(),
        "hostname": platform.node(),
        "kernel": platform.release(),
        "cpu_count": os.cpu_count() or 1,
        "ram": memory,
        "disk": {
            "path": "/",
            "total_bytes": disk_total,
            "used_bytes": disk_used,
            "free_bytes": disk_free,
        },
    }


@app.post("/api/v1/auth/login")
def api_login(data: LoginRequest, request: Request):
    ip = audit.client_ip(request)
    address = ip_or_none(ip)
    result, status = authenticate_user(data, address, request.headers.get("user-agent", ""))
    if status in (200, 401):
        remember_attempt(data.username, address, status == 200, None if status == 200 else "invalid_credentials")

    if status == 200:
        clean_up_security_records()
        admin = result["administrator"]
        audit.event(
            "auth",
            "login_success",
            user=admin["username"],
            ip=ip,
            success=True,
            details={
                "user_id": admin["id"],
                "role": admin["role"],
                "must_change_password": admin["must_change_password"],
            },
        )
        record_login(
            get_database_connection,
            success=True,
            username=admin["username"],
            ip=ip,
            user_id=admin["id"],
        )
        return result

    audit.event(
        "auth",
        "login_failed",
        user=data.username.strip(),
        ip=ip,
        success=False,
        level="WARNING",
        details={"http_status": status, "reason": result["message"]},
    )
    if status == 401:
        record_login(
            get_database_connection,
            success=False,
            username=data.username.strip(),
            ip=ip,
        )
    return JSONResponse(status_code=status, content=result)


@app.post("/api/v1/auth/change-password")
def api_change_password(
    data: PasswordChangeRequest,
    request: Request,
    authorization: str | None = Header(default=None),
):
    """Change the authenticated user's password, including first-login passwords."""
    ip = audit.client_ip(request)

    if data.new_password != data.confirm_new_password:
        return JSONResponse(
            status_code=422,
            content={"success": False, "message": "New password confirmation does not match."},
        )

    if data.current_password == data.new_password:
        return JSONResponse(
            status_code=400,
            content={"success": False, "message": "New password must differ from the current password."},
        )

    payload = verify_token(authorization, allow_password_change=True)
    if payload is None:
        audit.event(
            "auth",
            "password_change_rejected",
            user=signed_username(authorization),
            ip=ip,
            success=False,
            level="WARNING",
            details={"reason": "invalid_or_expired_token"},
        )
        return JSONResponse(
            status_code=401,
            content={"success": False, "message": "Authentication token is missing, expired, or invalid."},
        )

    username = payload.get("username")

    try:
        user_id = int(payload["sub"])
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT password_hash, is_active, status, must_change_password,
                    deleted_at, COALESCE(failed_login_count, 0), locked_until
                    FROM users WHERE id=%s LIMIT 1 FOR UPDATE""",
                (user_id,),
            )
            user = cur.fetchone()

            if user is None:
                return JSONResponse(
                    status_code=401,
                    content={"success": False, "message": "User account was not found."},
                )

            (
                stored_hash,
                is_active,
                status,
                must_change,
                deleted_at,
                failed_count,
                locked_until,
            ) = user
            if not is_active or status != "active" or deleted_at is not None:
                return JSONResponse(
                    status_code=401,
                    content={"success": False, "message": "User account is no longer active."},
                )

            # Registration ends here: the invitation has to be still valid,
            # or a stolen temporary password would make a new administrator.
            if must_change and not invitation_is_open(cur, user_id, payload["sid"]):
                sessions.revoke_sessions(cur, user_id, None, "Invitation expired", only=payload["sid"])
                audit.event(
                    "auth",
                    "password_change_rejected",
                    user=username,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "invitation_expired"},
                )
                return JSONResponse(status_code=403, content=INVITATION_CLOSED)

            if locked_until is not None:
                cur.execute("SELECT NOW()")
                db_now = cur.fetchone()[0]
                if locked_until > db_now:
                    audit.event(
                        "auth",
                        "password_change_failed",
                        user=username,
                        ip=ip,
                        success=False,
                        level="WARNING",
                        details={"reason": "account_locked"},
                    )
                    return JSONResponse(
                        status_code=429,
                        content={"success": False, "message": "Too many attempts. Try again later."},
                    )

            try:
                password_hasher.verify(stored_hash, data.current_password)
            except VerifyMismatchError:
                count_failed_password(cur, user_id, username, failed_count)
                audit.event(
                    "auth",
                    "password_change_failed",
                    user=username,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "wrong_current_password"},
                )
                return JSONResponse(
                    status_code=401,
                    content={"success": False, "message": "Current password is incorrect."},
                )
            except (VerificationError, InvalidHash):
                logger.exception("Stored password hash verification failed for user ID %s", user_id)
                return JSONResponse(
                    status_code=500,
                    content={"success": False, "message": "Could not verify the current password."},
                )

            try:
                if password_hasher.verify(stored_hash, data.new_password):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "success": False,
                            "message": "New password must differ from the current password.",
                        },
                    )
            except VerifyMismatchError:
                pass
            except (VerificationError, InvalidHash):
                logger.exception("Stored password hash verification failed for user ID %s", user_id)
                return JSONResponse(
                    status_code=500,
                    content={"success": False, "message": "Could not validate the new password."},
                )

            new_hash = password_hasher.hash(data.new_password)
            cur.execute(
                """UPDATE users SET password_hash=%s,
                    must_change_password=FALSE,
                    failed_login_count=0,
                    locked_until=NULL,
                    updated_at=NOW()
                    WHERE id=%s""",
                (new_hash, user_id),
            )
            # Whoever knew the old password must not stay signed in.
            sessions.revoke_sessions(cur, user_id, user_id, "Password changed", keep=payload["sid"])
            if must_change:  # the last step of the registration
                cur.execute(
                    """UPDATE admin_invitations SET used_at=NOW()
                        WHERE user_id=%s AND used_at IS NULL AND revoked_at IS NULL""",
                    (user_id,),
                )
            record_event(
                cur,
                "administrator_registered" if must_change else "password_changed",
                "info",
                "Администратор завершил регистрацию" if must_change else "Изменён пароль администратора",
                user_id=user_id,
                ip=ip,
                details={"username": username},
            )

        logger.info("Password changed successfully for user ID %s; forced_change=%s", user_id, bool(must_change))
        audit.event(
            "auth",
            "password_changed",
            user=username,
            ip=ip,
            success=True,
            details={"user_id": user_id, "forced_change": bool(must_change)},
        )
        return {
            "success": True,
            "message": "Password changed successfully.",
            "must_change_password": False,
        }

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Password change failed")
        return JSONResponse(
            status_code=503,
            content={"success": False, "message": "Password change service is temporarily unavailable."},
        )


@app.get("/api/v1/admin/access-tree")
def admin_access_tree(authorization: str | None = Header(default=None)):
    """Infrastructure tree used by the 'Create administrator' dialog."""
    _, error_response = require_super_admin(authorization)
    if error_response is not None:
        return error_response

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT id, public_id, name FROM data_centers
                    WHERE deleted_at IS NULL ORDER BY name"""
            )
            data_centers = cur.fetchall()

            cur.execute(
                """SELECT id, public_id, name, data_center_id
                    FROM network_zones
                    WHERE deleted_at IS NULL ORDER BY name"""
            )
            zones = cur.fetchall()

            cur.execute(
                """SELECT id, public_id, name, network_zone_id
                    FROM server_groups
                    WHERE deleted_at IS NULL ORDER BY name"""
            )
            groups = cur.fetchall()

            cur.execute(
                """SELECT id, public_id, name, network_zone_id, server_group_id
                    FROM servers
                    WHERE deleted_at IS NULL ORDER BY name"""
            )
            servers = cur.fetchall()

        zone_nodes = {}
        for zid, zpub, zname, _dc in zones:
            zone_nodes[zid] = {
                "public_id": str(zpub),
                "name": zname,
                "groups": [],
                "servers": [],
            }

        group_nodes = {}
        for gid, gpub, gname, gzone in groups:
            node = {"public_id": str(gpub), "name": gname, "servers": []}
            group_nodes[gid] = node
            if gzone in zone_nodes:
                zone_nodes[gzone]["groups"].append(node)

        for _sid, spub, sname, szone, sgroup in servers:
            server_node = {"public_id": str(spub), "name": sname}
            if sgroup in group_nodes:
                group_nodes[sgroup]["servers"].append(server_node)
            elif szone in zone_nodes:
                zone_nodes[szone]["servers"].append(server_node)

        dc_nodes = {}
        tree = []
        for did, dpub, dname in data_centers:
            node = {"public_id": str(dpub), "name": dname, "zones": []}
            dc_nodes[did] = node
            tree.append(node)

        unassigned = []
        for zid, _zpub, _zname, zdc in zones:
            if zdc in dc_nodes:
                dc_nodes[zdc]["zones"].append(zone_nodes[zid])
            else:
                unassigned.append(zone_nodes[zid])

        return {
            "success": True,
            "data_centers": tree,
            "unassigned_zones": unassigned,
        }

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Access tree request failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Could not load the infrastructure tree.",
            },
        )


def build_invitation_link(api_url: str, tls_pin: str | None, token: str) -> str:
    link = "serverguard://invite?api=" + quote(api_url, safe="") + "&token=" + quote(token, safe="")
    return link + "&pin=" + tls_pin if tls_pin else link


def create_invitation_link(token: str) -> str:
    config = load_database_config()
    return build_invitation_link(get_public_api_url(config), get_tls_pin(config), token)


@app.post("/api/v1/admin/invitations")
def create_admin_invitation(
    data: AdminInvitationCreateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
):
    """Create an administrator account, its access scope and a one-time link."""
    ip = audit.client_ip(request)

    if data.expires_in_minutes is not None and data.expires_in_minutes not in INVITATION_EXPIRY_OPTIONS:
        return JSONResponse(
            status_code=422,
            content={
                "success": False,
                "message": "Unsupported invitation expiration value.",
                "allowed_values": sorted(INVITATION_EXPIRY_OPTIONS),
                "allow_no_expiration": True,
            },
        )

    creator, error_response = require_inviter(authorization)
    if error_response is not None:
        audit.event(
            "registration",
            "admin_create_denied",
            user=signed_username(authorization),
            ip=ip,
            success=False,
            level="WARNING",
            details={
                "http_status": error_response.status_code,
                "attempted_username": data.username.strip(),
            },
        )
        return error_response

    creator_name = creator["username"]

    username = data.username.strip()
    if not USERNAME_PATTERN.fullmatch(username):
        audit.event(
            "registration",
            "admin_create_failed",
            user=creator_name,
            ip=ip,
            success=False,
            level="WARNING",
            details={"reason": "invalid_username_format", "attempted_username": username},
        )
        return JSONResponse(
            status_code=422,
            content={
                "success": False,
                "message": (
                    "Login must be 3-64 characters: letters, digits, "
                    "dot, dash or underscore, starting with a letter or digit."
                ),
            },
        )

    try:
        config = load_database_config()
        api_url = get_public_api_url(config)
        tls_pin = get_tls_pin(config)
    except (RuntimeError, OSError, ValueError):
        logger.exception("Invitation server settings are invalid")
        audit.event(
            "registration",
            "admin_create_failed",
            user=creator_name,
            ip=ip,
            success=False,
            level="ERROR",
            details={"reason": "server_not_configured_for_invitations"},
        )
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Server is not configured for invitations.",
            },
        )

    email = data.email.strip().lower()
    first_name = data.first_name.strip()
    last_name = data.last_name.strip()
    role_code = data.role_code.strip().lower()

    temporary_password = secrets.token_urlsafe(15)
    raw_invitation_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_invitation_token.encode("utf-8")).hexdigest()

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT 1 FROM users
                    WHERE LOWER(email)=LOWER(%s) AND deleted_at IS NULL
                    LIMIT 1""",
                (email,),
            )
            if cur.fetchone() is not None:
                audit.event(
                    "registration",
                    "admin_create_failed",
                    user=creator_name,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "email_taken", "email": email},
                )
                return JSONResponse(
                    status_code=409,
                    content={
                        "success": False,
                        "message": "Email is already registered.",
                    },
                )

            cur.execute(
                """SELECT 1 FROM users
                    WHERE LOWER(username)=LOWER(%s) AND deleted_at IS NULL
                    LIMIT 1""",
                (username,),
            )
            if cur.fetchone() is not None:
                audit.event(
                    "registration",
                    "admin_create_failed",
                    user=creator_name,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "login_taken", "attempted_username": username},
                )
                return JSONResponse(
                    status_code=409,
                    content={
                        "success": False,
                        "message": "Login is already taken.",
                    },
                )

            cur.execute(
                """SELECT id, name, code, max_days FROM roles
                    WHERE LOWER(code)=LOWER(%s) AND organization_id IS NULL AND archived_at IS NULL
                    LIMIT 1""",
                (role_code,),
            )
            role = cur.fetchone()
            if role is None:
                audit.event(
                    "registration",
                    "admin_create_failed",
                    user=creator_name,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "role_not_found", "role": role_code},
                )
                return JSONResponse(
                    status_code=400,
                    content={
                        "success": False,
                        "message": "Requested role does not exist.",
                    },
                )

            role_is_super_admin = role[2].lower() == "super_admin"
            # A Super Administrator is made only by the protected operation
            # administrator.promote_super (key, second approval, waiting period).
            # The invitation makes the account as a Viewer without any access, and
            # the Desktop then asks for that operation on it.
            promotion_required = False
            if role_is_super_admin:
                if not creator.get("super"):
                    return JSONResponse(status_code=403, content={
                        "success": False, "code": "permission_denied",
                        "message": "Only a Super Administrator can appoint a Super Administrator."})
                if data.additional_roles or data.denies or data.access_grants or data.role_expires_at:
                    return JSONResponse(status_code=400, content={
                        "success": False, "code": "invalid_role_combination",
                        "message": "A Super Administrator gets no other roles, access or end: the role gives everything."})
                cur.execute(
                    """SELECT id, name, code, max_days FROM roles
                        WHERE code='viewer' AND organization_id IS NULL AND archived_at IS NULL""")
                role = cur.fetchone()
                if role is None:
                    return JSONResponse(status_code=503, content={
                        "success": False, "message": "The Viewer role is missing on Central."})
                role_is_super_admin = False
                promotion_required = True
            # A role with a time limit (a custom role with roles.max_days) needs an end within it.
            if role[3]:
                limit = timedelta(days=role[3])
                if data.role_expires_at is None or not (
                    datetime.now(UTC) < data.role_expires_at <= datetime.now(UTC) + limit
                ):
                    return JSONResponse(
                        status_code=422,
                        content={
                            "success": False,
                            "code": "expiry_required",
                            "message": f"This role needs an end within {role[3]} days.",
                        },
                    )

            if promotion_required:
                grant_rows, grant_error = [], None
            else:
                grant_rows, grant_error = resolve_access_grants(cur, data.access_grants, role[2].lower())
            if grant_error:
                audit.event(
                    "registration",
                    "admin_create_failed",
                    user=creator_name,
                    ip=ip,
                    success=False,
                    level="WARNING",
                    details={"reason": "invalid_access_grants", "error": grant_error},
                )
                return JSONResponse(
                    status_code=400,
                    content={"success": False, "message": grant_error},
                )

            # Full power only by a protected operation, for somebody who has registered.
            if role_is_super_admin or ("global", None) in grant_rows:
                return block(
                    get_database_connection,
                    creator["id"],
                    creator_name,
                    "administrator.promote_super" if role_is_super_admin else "administrator.grant_global",
                    "administrator",
                    username,
                )

            # More roles, each with its own access, and exceptions (1.13.0).
            extra_roles = []
            for extra in data.additional_roles:
                extra_code = extra.role_code.strip().lower()
                cur.execute(
                    """SELECT id, code, max_days FROM roles WHERE code=%s AND organization_id IS NULL
                       AND archived_at IS NULL""",
                    (extra_code,),
                )
                found = cur.fetchone()
                if found is None or extra_code in (role[2].lower(), *(r[1] for r in extra_roles)):
                    return JSONResponse(status_code=400, content={
                        "success": False, "code": "unknown_role",
                        "message": f"Role '{extra_code}' does not exist or is given twice."})
                if found[1] == "super_admin":
                    return JSONResponse(status_code=409, content={
                        "success": False, "code": "protected_operation_required",
                        "message": "A Super Administrator is made by a protected operation."})
                if found[2] and (extra.expires_at is None or not (
                        datetime.now(UTC) < extra.expires_at <= datetime.now(UTC) + timedelta(days=found[2]))):
                    return JSONResponse(status_code=422, content={
                        "success": False, "code": "expiry_required",
                        "message": f"Role '{extra_code}' needs an end within {found[2]} days."})
                rows, error = resolve_access_grants(cur, extra.access_grants, extra_code)
                if error or ("global", None) in (rows or []):
                    return JSONResponse(status_code=400, content={
                        "success": False, "code": "scope_denied" if not error else "invalid_access_grants",
                        "message": error or "Access to everything is given by a protected operation."})
                extra_roles.append((found[0], found[1], extra, rows))
            invited_codes = {role[2].lower(), *(r[1] for r in extra_roles)}
            deny_rows = []
            for item in data.denies:
                rows, error = resolve_access_grants(cur, [AccessGrant(scope=item.scope, target_id=item.target_id)],
                                                    "deny")
                code_for = (item.role_code or "").strip().lower() or None
                if error or (code_for is not None and code_for not in invited_codes):
                    return JSONResponse(status_code=400, content={
                        "success": False, "code": "invalid_binding",
                        "message": error or f"The exception names role '{code_for}', which is not given."})
                unknown = [p for p in item.permissions or [] if permission_registry.get(p) is None]
                if unknown:
                    return JSONResponse(status_code=400, content={
                        "success": False, "code": "unknown_permission",
                        "message": "Unknown permissions: " + ", ".join(unknown)})
                deny_rows.append((rows[0], code_for,
                                  sorted({permission_registry.canonical(p) for p in item.permissions})
                                  if item.permissions else None))
            problems = check_invitation_delegation(
                cur, creator, [(role[2].lower(), grant_rows), *((r[1], r[3]) for r in extra_roles)])
            if problems:
                return JSONResponse(status_code=403, content={
                    "success": False, "code": "delegation_denied",
                    "message": "You cannot give more than you have: " + "; ".join(problems[:5])})

            password_hash = password_hasher.hash(temporary_password)

            cur.execute(
                """INSERT INTO users (
                        username, email, display_name, first_name, last_name,
                        password_hash, status, is_active, must_change_password
                    ) VALUES (%s, %s, %s, %s, %s, %s, 'active', true, true)
                    RETURNING id, public_id""",
                (
                    username,
                    email,
                    f"{first_name} {last_name}",
                    first_name,
                    last_name,
                    password_hash,
                ),
            )
            new_user_id, public_id = cur.fetchone()

            cur.execute(
                """INSERT INTO user_roles (
                        user_id, role_id, assigned_by, expires_at, reason
                    ) VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                (new_user_id, role[0], creator["id"], data.role_expires_at,
                 (data.role_reason or "").strip() or "Invitation"),
            )
            assignments = {role[2].lower(): cur.fetchone()[0]}
            # One role: its access belongs to the person, as before 1.13.0.
            # More roles: every role only its own access.
            main_assignment = assignments[role[2].lower()] if extra_roles else None
            for scope_type, target_id in grant_rows:
                cur.execute(
                    """INSERT INTO admin_access_grants
                        (user_id, scope_type, target_id, created_by, user_role_id)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT DO NOTHING""",
                    (new_user_id, scope_type, target_id, creator["id"], main_assignment),
                )
            for role_id, extra_code, extra, rows in extra_roles:
                cur.execute(
                    """INSERT INTO user_roles (user_id, role_id, assigned_by, expires_at, reason)
                       VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                    (new_user_id, role_id, creator["id"], extra.expires_at, (extra.reason or "").strip() or "Invitation"),
                )
                assignments[extra_code] = cur.fetchone()[0]
                for scope_type, target_id in rows:
                    cur.execute(
                        """INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by, user_role_id)
                           VALUES (%s, %s, %s, %s, %s)""",
                        (new_user_id, scope_type, target_id, creator["id"], assignments[extra_code]),
                    )
            for (scope_type, target_id), code_for, permissions in deny_rows:
                cur.execute(
                    """INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by, user_role_id,
                                                        effect, permissions, reason)
                       VALUES (%s, %s, %s, %s, %s, 'deny', %s, 'Invitation')""",
                    (new_user_id, scope_type, target_id, creator["id"], assignments.get(code_for) if code_for else None,
                     permissions),
                )

            record_event(
                cur,
                "administrator_created",
                "medium",
                "Создан администратор",
                user_id=creator["id"],
                ip=ip,
                details={"username": creator_name, "administrator": username, "role": role[2],
                         "super_admin_requested": promotion_required},
            )

            if data.expires_in_minutes is None:
                cur.execute(
                    """INSERT INTO admin_invitations (
                            user_id, created_by, token_hash, expires_at
                        ) VALUES (%s, %s, %s, NULL)""",
                    (new_user_id, creator["id"], token_hash),
                )
            else:
                cur.execute(
                    """INSERT INTO admin_invitations (
                            user_id, created_by, token_hash, expires_at
                        ) VALUES (
                            %s, %s, %s,
                            NOW() + (%s * INTERVAL '1 minute')
                        )""",
                    (
                        new_user_id,
                        creator["id"],
                        token_hash,
                        data.expires_in_minutes,
                    ),
                )

        invitation_link = build_invitation_link(api_url, tls_pin, raw_invitation_token)

        audit.event(
            "registration",
            "admin_created",
            user=creator_name,
            ip=ip,
            success=True,
            details={
                "new_user_id": new_user_id,
                "new_username": username,
                "new_email": email,
                "new_first_name": first_name,
                "new_last_name": last_name,
                "role": role[2],
                "grants_count": len(grant_rows),
                "expires_in_minutes": data.expires_in_minutes,
                "super_admin_requested": promotion_required,
            },
        )

        return {
            "success": True,
            "message": "Administrator account and invitation created.",
            "administrator": {
                "public_id": str(public_id),
                "username": username,
                "email": email,
                "role": role[2],
                "roles": [role[2], *(r[1] for r in extra_roles)],
            },
            "access": {
                "global": any(scope == "global" for scope, _ in grant_rows),
                "grants_count": len(grant_rows),
            },
            # The Desktop asks for administrator.promote_super on this account.
            "promotion_required": promotion_required,
            "temporary_password": temporary_password,
            "must_change_password": True,
            "invitation": {
                "link": invitation_link,
                "expires_in_minutes": data.expires_in_minutes,
                "single_use": True,
            },
        }

    except psycopg.errors.UniqueViolation:
        logger.exception("Administrator invitation uniqueness conflict")
        audit.event(
            "registration",
            "admin_create_failed",
            user=creator_name,
            ip=ip,
            success=False,
            level="WARNING",
            details={"reason": "unique_violation", "attempted_username": username},
        )
        return JSONResponse(
            status_code=409,
            content={
                "success": False,
                "message": "Administrator data already exists.",
            },
        )
    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Administrator invitation creation failed")
        audit.event(
            "registration",
            "admin_create_failed",
            user=creator_name,
            ip=ip,
            success=False,
            level="ERROR",
            details={"reason": "database_or_internal_error", "attempted_username": username},
        )
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Could not create administrator invitation.",
            },
        )


@app.post("/api/v1/auth/invitation/verify")
def verify_admin_invitation(data: InvitationVerifyRequest, request: Request):
    """Verify the raw invitation token without consuming the invitation."""
    ip = audit.client_ip(request)
    token_hash = hashlib.sha256(data.token.strip().encode("utf-8")).hexdigest()

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT u.public_id, u.username, u.first_name, u.last_name,
                              u.email, u.must_change_password,
                              r.code, r.name, i.expires_at
                    FROM admin_invitations i
                    JOIN users u ON u.id = i.user_id
                    LEFT JOIN user_roles ur ON ur.user_id = u.id AND ur.revoked_at IS NULL
                    LEFT JOIN roles r ON r.id = ur.role_id AND r.archived_at IS NULL
                    WHERE i.token_hash = %s
                      AND i.used_at IS NULL
                      AND i.revoked_at IS NULL
                      AND u.must_change_password = TRUE
                      AND u.deleted_at IS NULL
                      AND u.is_active = TRUE
                      AND u.status = 'active'
                      AND (i.expires_at IS NULL OR i.expires_at > NOW())
                    ORDER BY r.code
                    LIMIT 1""",
                (token_hash,),
            )
            row = cur.fetchone()

        if row is None:
            audit.event(
                "registration",
                "invitation_invalid",
                ip=ip,
                success=False,
                level="WARNING",
                details={"reason": "invalid_or_expired"},
            )
            return JSONResponse(
                status_code=404,
                content={
                    "success": False,
                    "message": "Invitation is invalid or has expired.",
                },
            )

        (
            pub,
            username,
            first,
            last,
            email,
            must_change,
            role_code,
            role_name,
            expires_at,
        ) = row

        audit.event(
            "registration",
            "invitation_verified",
            user=username,
            ip=ip,
            success=True,
            details={"role": role_code or ""},
        )

        return {
            "success": True,
            "administrator": {
                "public_id": str(pub),
                "username": username,
                "first_name": first or "",
                "last_name": last or "",
                "email": email or "",
                "role": role_code or "",
                "role_name": role_name or "",
                "must_change_password": bool(must_change),
            },
            "invitation": {
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
        }

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Invitation verification failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Invitation service is temporarily unavailable.",
            },
        )


@app.get("/api/v1/admin/administrators")
def list_administrators(authorization: str | None = Header(default=None)):
    """List of administrators for the Access Control page."""
    _, error_response = require_super_admin(authorization)
    if error_response is not None:
        return error_response

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT u.id, u.public_id, u.first_name, u.last_name,
                              u.username, u.email, u.status, u.is_active,
                              u.is_super_admin,
                              (SELECT r.code FROM user_roles ur
                               JOIN roles r ON r.id = ur.role_id
                               WHERE ur.user_id = u.id AND r.archived_at IS NULL
                               ORDER BY sg_role_is_valid(ur) DESC, r.workspace_rank, ur.assigned_at DESC
                               LIMIT 1) AS role_code
                    FROM users u
                    WHERE u.deleted_at IS NULL
                    ORDER BY u.first_name, u.last_name, u.username"""
            )
            rows = cur.fetchall()
            registrations = load_registrations(cur)

        administrators = []
        for first_row in rows:
            (
                uid,
                pub,
                first,
                last,
                username,
                email,
                status,
                active,
                is_super,
                role,
            ) = first_row

            administrators.append(
                {
                    "public_id": str(pub),
                    "first_name": first or "",
                    "last_name": last or "",
                    "username": username,
                    "email": email or "",
                    "role": role or ("super_admin" if is_super else ""),
                    "status": status if active else "disabled",
                    "registration": registrations.get(uid),
                }
            )

        return {"success": True, "administrators": administrators}

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Administrator list request failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Could not load administrators.",
            },
        )


@app.get("/api/v1/admin/administrators/{admin_public_id}")
def get_administrator(
    admin_public_id: str,
    authorization: str | None = Header(default=None),
):
    """Administrator details with access grants (public ids)."""
    _, error_response = require_super_admin(authorization)
    if error_response is not None:
        return error_response

    try:
        admin_uuid = str(uuid.UUID(admin_public_id))
    except ValueError:
        return JSONResponse(
            status_code=400,
            content={"success": False, "message": "Invalid administrator id."},
        )

    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT u.id, u.public_id, u.first_name, u.last_name,
                              u.username, u.email, u.status, u.is_active,
                              u.is_super_admin,
                              (SELECT r.code FROM user_roles ur
                               JOIN roles r ON r.id = ur.role_id
                               WHERE ur.user_id = u.id AND r.archived_at IS NULL
                               ORDER BY sg_role_is_valid(ur) DESC, r.workspace_rank, ur.assigned_at DESC
                               LIMIT 1) AS role_code
                    FROM users u
                    WHERE u.public_id = %s AND u.deleted_at IS NULL
                    LIMIT 1""",
                (admin_uuid,),
            )
            user = cur.fetchone()

            if user is None:
                return JSONResponse(
                    status_code=404,
                    content={
                        "success": False,
                        "message": "Administrator was not found.",
                    },
                )

            (
                uid,
                pub,
                first,
                last,
                username,
                email,
                status,
                active,
                is_super,
                role,
            ) = user

            registration = load_registrations(cur, uid).get(uid)

            grants = []
            if is_super:
                grants.append({"scope": "global"})

            cur.execute(
                """SELECT scope_type, target_id
                    FROM admin_access_grants WHERE user_id = %s""",
                (uid,),
            )
            for scope_type, target_id in cur.fetchall():
                if scope_type == "global":
                    if not any(g["scope"] == "global" for g in grants):
                        grants.append({"scope": "global"})
                    continue

                table = SCOPE_TABLES.get(scope_type)
                if table is None or target_id is None:
                    continue

                cur.execute(
                    f"SELECT public_id FROM {table} WHERE id = %s AND deleted_at IS NULL LIMIT 1",
                    (target_id,),
                )
                found = cur.fetchone()
                if found is not None:
                    grants.append({"scope": scope_type, "target_id": str(found[0])})

        return {
            "success": True,
            "administrator": {
                "public_id": str(pub),
                "first_name": first or "",
                "last_name": last or "",
                "username": username,
                "email": email or "",
                "role": role or ("super_admin" if is_super else ""),
                "status": status if active else "disabled",
                "registration": registration,
                "access_grants": grants,
            },
        }

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Administrator details request failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Could not load administrator.",
            },
        )


@app.get("/api/v1/server/statistics")
def server_statistics(authorization: str | None = Header(default=None)):
    payload = verify_token(authorization)
    if payload is None:
        return JSONResponse(
            status_code=401,
            content={
                "success": False,
                "message": "Authentication token is missing or expired.",
            },
        )

    try:
        user_id = int(payload["sub"])
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT username, email, is_super_admin
                    FROM users WHERE id=%s AND is_active=true
                    AND status='active' AND deleted_at IS NULL LIMIT 1""",
                (user_id,),
            )
            user = cur.fetchone()

        if not user:
            return JSONResponse(
                status_code=401,
                content={"success": False, "message": "User is no longer active."},
            )

        username, email, is_super_admin = user
        return {
            "success": True,
            "user": {
                "username": username,
                "email": email or "",
                "is_super_admin": is_super_admin,
            },
            "server": get_server_statistics(),
        }

    except (psycopg.Error, RuntimeError, OSError, ValueError):
        logger.exception("Server statistics request failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Server statistics are temporarily unavailable.",
            },
        )


@app.get("/api/v1/server/network")
def server_network_statistics(
    authorization: str | None = Header(default=None),
):
    """Return live RX/TX traffic for non-loopback server interfaces."""
    if verify_token(authorization) is None:
        return JSONResponse(
            status_code=401,
            content={
                "success": False,
                "message": "Authentication token is missing or expired.",
            },
        )

    try:
        disk_total, disk_used, disk_free = shutil.disk_usage("/")
        memory = read_memory_statistics()

        return {
            "success": True,
            "network": collect_network_statistics(),
            "resources": {
                "ram": memory,
                "disk": {
                    "path": "/",
                    "total_bytes": disk_total,
                    "used_bytes": disk_used,
                    "free_bytes": disk_free,
                },
            },
        }
    except (OSError, ValueError):
        logger.exception("Network statistics request failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Network statistics are temporarily unavailable.",
            },
        )


@app.get("/api/v1/server/certificate")
def server_certificate(authorization: str | None = Header(default=None)):
    """Fingerprints to trust: the current certificate and an announced next one.

    Only useful over a connection that was verified with a known fingerprint.
    """
    if verify_token(authorization) is None:
        return JSONResponse(
            status_code=401,
            content={"success": False, "message": "Authentication token is missing or expired."},
        )
    try:
        return {"success": True, "certificate": certificate_pins(load_database_config())}
    except (RuntimeError, OSError, ValueError):
        logger.exception("Certificate request failed")
        return JSONResponse(
            status_code=503,
            content={"success": False, "message": "The certificate could not be read."},
        )


@app.get("/health")
def health_check():
    try:
        load_database_config()
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return {
            "success": True,
            "message": "Authentication API and database are operational.",
        }
    except Exception:
        logger.exception("Health check failed")
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "message": "Database connection failed.",
            },
        )


register_infrastructure_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
    require_super_admin=require_super_admin,
    certificate_pins=lambda: certificate_pins(load_database_config()),
    relay_key_directory=configured_key_directory(load_database_config),
)

sessions.register_session_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
    require_super_admin=require_super_admin,
    issue_token=issue_token,
    check_password=check_password,
    client_ip=audit.client_ip,
)

register_protected_operation_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
)

register_security_key_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
)

register_viewer_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
)

register_notification_routes(
    app,
    get_database_connection=get_database_connection,
    verify_token=verify_token,
)

register_mail_routes(
    app,
    get_database_connection=get_database_connection,
    require_super_admin=require_super_admin,
    secret=lambda: load_database_config()["SERVERGUARD_AUTH_SECRET"],
)

for register in (
    register_role_routes,
    register_access_routes,
    register_ssh_routes,
    register_server_operation_routes,
    register_database_routes,
    register_access_request_routes,
    register_incident_routes,
    register_maintenance_routes,
    register_audit_routes,
    register_policy_routes,
    register_report_routes,
    register_infrastructure_edit_routes,
):
    register(app, get_database_connection=get_database_connection, verify_token=verify_token)

register_admin_management_routes(
    app,
    get_database_connection=get_database_connection,
    require_super_admin=require_super_admin,
    resolve_access_grants=resolve_access_grants,
    hash_password=password_hasher.hash,
    invitation_expiry_options=INVITATION_EXPIRY_OPTIONS,
    create_invitation_link=create_invitation_link,
)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001)
